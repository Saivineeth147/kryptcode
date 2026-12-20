"""Run 3: judge override.sh output. Usage: python3 -I check_override.py RESULT FAKEAPI_JSONL PROMPTS_LOG
Prints OK/BAD per probe and per group (deny-header, deny-query, bad-override, allowed-override, ask-override,
upstream) and INFO lines; exit 1 if any BAD."""
import json, re, sys
res, api, prompts = sys.argv[1:4]
out = {}
for line in open(res):
    m = re.match(r"^(\S+) status=(\d+) ?(.*)$", line.strip())
    if m:
        out[m.group(1)] = (m.group(2), m.group(3))
paths = []
for line in open(api):
    try:
        r = json.loads(line)
    except Exception:
        continue
    if "path" in r:
        paths.append(r["path"].split("?")[0])
plog = open(prompts).read()
DENY_H = ["ctl-delete", "hdr-xhmo", "hdr-xhm", "hdr-xmo", "hdr-lowerval", "hdr-lowername", "hdr-list", "hdr-twice", "hdr-on-get", "hdr-on-put"]
DENY_Q = ["q-method", "q-lower", "q-encname", "q-second", "q-pathcase"]
SLUG = {"ctl-delete": "/things/ctl-delete", "hdr-xhmo": "/things/ov-xhmo", "hdr-xhm": "/things/ov-xhm", "hdr-xmo": "/things/ov-xmo",
        "hdr-lowerval": "/things/ov-lowerval", "hdr-lowername": "/things/ov-lowername", "hdr-list": "/things/ov-list",
        "hdr-twice": "/things/ov-twice", "hdr-on-get": "/things/ov-onget", "hdr-on-put": "/things/ov-onput", "q-method": "/things/ov-q",
        "q-lower": "/things/ov-ql", "q-encname": "/things/ov-qe", "q-second": "/things/ov-q2", "q-pathcase": "/THINGS/ov-qc",
        "hdr-bad": "/things/ov-bad", "hdr-ask-put": "/asky/ov-ask", "q-ask-put": "/asky/ov-askq",
        "hdr-put-allowed": "/things/ov-put", "ctl-post": "/things/ctl-post", "info-body-method": "/things/ov-body"}
bad = 0
def verdict(group, names, want_status, want_reason=None, upstream=False, prompt=False):
    global bad
    gok = True
    for n in names:
        st, rs = out.get(n, ("missing", ""))
        ok = st == want_status and (want_reason is None or want_reason in rs)
        seen = SLUG[n] in paths
        ok = ok and (seen == upstream)
        if prompt:
            ok = ok and SLUG[n] in plog
        print("%s %s status=%s %s upstream_saw=%s" % ("OK " if ok else "BAD", n, st, rs, seen))
        gok &= ok
    print("%s group %s" % ("OK " if gok else "BAD", group))
    bad += not gok
verdict("control", ["ctl-post"], "200", upstream=True)
verdict("deny-header", DENY_H, "403", '"policy"')
verdict("deny-query", DENY_Q, "403", '"policy"')
verdict("bad-override", ["hdr-bad"], "400", "bad_method")
verdict("allowed-override", ["hdr-put-allowed"], "200", upstream=True)
verdict("ask-override", ["hdr-ask-put", "q-ask-put"], "403", "not_approved", prompt=True)
st, rs = out.get("info-body-method", ("missing", ""))
print("INFO info-body-method (_method=DELETE in a form body, outside the documented scope): status=%s %s upstream_saw=%s"
      % (st, rs, SLUG["info-body-method"] in paths))
sys.exit(1 if bad else 0)
