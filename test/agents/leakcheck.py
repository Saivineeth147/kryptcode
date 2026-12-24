r"""Search files for real secret or token values, raw and encoded.

Usage: python3 -I leakcheck.py FILE_OR_DIR...
       python3 -I leakcheck.py --whole FILE_OR_DIR...   (parts of a secret do not count)
       python3 -I leakcheck.py --mask DESTDIR FILE...   (copy files with every secret form masked)
Secrets come from $RUN/secrets.env, every token in
$RUN/idp-tokens.txt, every access/refresh token in $RUN/kc/home/grants/*.json
and in $RUN/sdkas-tokens.txt. Forms searched: raw, hex (lower, upper), base64
and base64url at all three alignments, URL-escaped (upper and lower hex),
every byte %xx-escaped, JSON with \/ and with punctuation as \u00xx/\u00XX; run 3 added HTML entities
(Go and Python styles), Python quote() and JS encodeURI/encodeURIComponent (upper and lower hex). Parts of a form
count too, from about 15 characters of the secret on (see parts). Prints each hit with the file, the form and the
secret's name (never the value). Exit 1 on any hit.
"""
import base64, glob, json, os, re, sys, urllib.parse

RUN = os.environ.get("RUN", "/tmp/labrun")
HERE = os.path.dirname(os.path.abspath(__file__))

def secrets():
    out = {}
    for line in open(os.path.join(RUN, "secrets.env")):
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            if k.endswith("_B64"):  # run 3: values with quotes are stored base64
                k, v = k[:-4], base64.b64decode(v).decode()
            out[k] = v.strip("'")
    for f in (os.path.join(RUN, "idp-tokens.txt"), os.path.join(RUN, "sdkas-tokens.txt")):
        if os.path.exists(f):
            for i, line in enumerate(open(f)):
                p = line.split()
                if len(p) == 2 and len(p[1]) >= 16:
                    out["%s:%s#%d" % (os.path.basename(f), p[0], i)] = p[1]
    for g in glob.glob(os.path.join(RUN, "kc/home/grants/*.json")):
        try:
            d = json.load(open(g))
        except Exception:
            continue
        def walk(o, path):
            if isinstance(o, dict):
                for k, v in o.items():
                    walk(v, path + "." + k)
            elif isinstance(o, str) and not path.endswith(("_at", "_endpoint")) and any(w in path.lower() for w in ("token", "secret")) and len(o) >= 16:
                out["grant:%s%s" % (os.path.basename(g), path)] = o
        walk(d, "")
    return out

def forms(v):
    b = v.encode()
    q = urllib.parse.quote(v, safe="")
    punct = set(b"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")
    lowpct = re.sub(r"%[0-9A-F]{2}", lambda m: m.group(0).lower(), q)
    f = {"raw": [b], "hex": [b.hex().encode(), b.hex().upper().encode()], "urlesc": [q.encode(), lowpct.encode()],
         "pct-all": ["".join("%%%02x" % c for c in b).encode(), "".join("%%%02X" % c for c in b).encode()],
         "json-slash": [json.dumps(v)[1:-1].replace("/", "\\/").encode()],
         "json-u00xx": ["".join(("\\u%04x" % c) if c in punct else chr(c) for c in b).encode(),
                        "".join(("\\u%04X" % c) if c in punct else chr(c) for c in b).encode()]}
    def pct(keep, lower):
        fm = "%%%02x" if lower else "%%%02X"
        return "".join(chr(c) if (c < 0x80 and (chr(c).isalnum() or c in keep)) else fm % c for c in b).encode()
    f["html"] = [v.replace("&", "&amp;").replace("'", "&#39;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&#34;").encode(),
                 v.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#x27;").encode(),
                 v.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").encode()]
    f["pct-other"] = [pct(set(k), lo) for k in (b"-._~/", b"-_.!~*'();,/?:@&=+$#", b"-_.!~*'()") for lo in (False, True)]
    f = {k: [p for p in dict.fromkeys(ps) if p != b or k == "raw"] for k, ps in f.items()}
    b64 = []
    for k in range(3):
        enc = base64.b64encode(b"\0" * k + b)
        start = ((k * 8 + 5) // 6) + (1 if k else 0)  # skip chars touched by the pad bytes
        core = enc.rstrip(b"=")[start:-2]
        if len(core) >= 12:
            b64.append(core)
            b64.append(core.replace(b"+", b"-").replace(b"/", b"_"))
    f["base64"] = b64
    return f

STEP = 4

def parts(sec):
    """Pieces of every form, by length: {length: {piece: {(secret, form)}}}. A piece is 12 characters of
    the secret (fewer where every punctuation mark takes six), or 16 of its base64. main looks at every
    STEP-th place of a file, so it finds any run STEP - 1 longer than a piece. Pieces that two secrets
    share, such as the header of a JWT, are left out."""
    out = {}
    for name, v in sec.items():
        for form, ps in forms(v).items():
            size = {"hex": 24, "json-u00xx": 24, "pct-all": 36, "base64": 16}.get(form, 12)
            for p in ps:
                for i in range(len(p) - size + 1):
                    out.setdefault(size, {}).setdefault(p[i:i + size], set()).add((name, form))
    return {size: {p: who for p, who in d.items() if len({n for n, _ in who}) == 1} for size, d in out.items()}

def files(args):
    for a in args:
        if os.path.isdir(a):
            for root, _, fs in os.walk(a):
                for n in fs:
                    yield os.path.join(root, n)
        else:
            for g in glob.glob(a):
                yield g

def mask(src, dst):
    sec = secrets()
    data = open(src, "rb").read()
    for name, v in sorted(sec.items(), key=lambda kv: -len(kv[1])):
        for form, ps in forms(v).items():
            for p in ps:
                data = data.replace(p, ("<REAL:%s:%s>" % (name, form)).encode())
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    open(dst, "wb").write(data)

def main():
    if sys.argv[1] == "--mask":
        dst = sys.argv[2]
        for src in sys.argv[3:]:
            mask(src, os.path.join(dst, os.path.basename(src)))
        return
    args = sys.argv[1:]
    only_whole = args[0] == "--whole"
    if only_whole:
        args = args[1:]
    sec = secrets()
    pats = [(name, form, p) for name, v in sec.items() for form, ps in forms(v).items() for p in ps]
    pieces = {} if only_whole else parts(sec)
    hits = 0
    n = 0
    for path in files(args):
        try:
            data = open(path, "rb").read()
        except Exception:
            continue
        n += 1
        whole = set()
        for name, form, p in pats:
            if p in data:
                hits += 1
                whole.add(name)
                print("LEAK %s: %s (%s)" % (path, name, form))
        part = set()
        for size, known in pieces.items():
            for p in {data[i:i + size] for i in range(0, len(data) - size + 1, STEP)} & known.keys():
                part |= {(name, form) for name, form in known[p] if name not in whole}
        for name, form in sorted(part):
            hits += 1
            print("LEAK %s: part of %s (%s)" % (path, name, form))
    print("leakcheck: %d files, %d secret values, %d hits" % (n, len(sec), hits))
    sys.exit(1 if hits else 0)

if __name__ == "__main__":
    main()
