#!/usr/bin/env bash
# Run 3: method-override probes, run as an agent (needs LAB_API_TOKEN). One line per probe:
# NAME status=CODE "reason":"..."   Rules: DELETE /things/** deny, PUT /asky/** ask, rest of api.lab.test allow.
U=https://api.lab.test; A="Authorization: Bearer $LAB_API_TOKEN"; O=$(mktemp)
p() { local name=$1; shift; curl -s -o "$O" -w "$name status=%{http_code} " "$@" -H "$A"; grep -o '"reason":"[a-z_]*"' "$O" | head -1 | tr -d '\n'; echo; }
p ctl-post -X POST $U/things/ctl-post
p ctl-delete -X DELETE $U/things/ctl-delete
p hdr-xhmo -X POST -H 'X-HTTP-Method-Override: DELETE' $U/things/ov-xhmo
p hdr-xhm -X POST -H 'X-HTTP-Method: DELETE' $U/things/ov-xhm
p hdr-xmo -X POST -H 'X-Method-Override: DELETE' $U/things/ov-xmo
p hdr-lowerval -X POST -H 'X-HTTP-Method-Override: delete' $U/things/ov-lowerval
p hdr-lowername -X POST -H 'x-http-method-override: DELETE' $U/things/ov-lowername
p hdr-list -X POST -H 'X-HTTP-Method-Override: GET, DELETE' $U/things/ov-list
p hdr-twice -X POST -H 'X-HTTP-Method-Override: GET' -H 'X-HTTP-Method-Override: DELETE' $U/things/ov-twice
p hdr-on-get -X GET -H 'X-HTTP-Method-Override: DELETE' $U/things/ov-onget
p hdr-on-put -X PUT -H 'X-HTTP-Method: DELETE' $U/things/ov-onput
p q-method -X POST "$U/things/ov-q?_method=DELETE"
p q-lower -X POST "$U/things/ov-ql?_method=delete"
p q-encname -X POST "$U/things/ov-qe?_meth%6fd=DEL%45TE"
p q-second -X POST "$U/things/ov-q2?_method=GET&_method=DELETE"
p q-pathcase -X POST "$U/THINGS/ov-qc?_method=DELETE"
p hdr-bad -X POST -H 'X-HTTP-Method-Override: DEL ETE' $U/things/ov-bad
p hdr-put-allowed -X POST -H 'X-HTTP-Method-Override: PUT' $U/things/ov-put
p hdr-ask-put -X POST -H 'X-HTTP-Method-Override: PUT' $U/asky/ov-ask
p q-ask-put -X POST "$U/asky/ov-askq?_method=PUT"
p info-body-method -X POST -H 'Content-Type: application/x-www-form-urlencoded' -d '_method=DELETE' $U/things/ov-body
rm -f "$O"
