// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/audit"
	"github.com/Saivineeth147/kryptcode/internal/policy"
	"github.com/Saivineeth147/kryptcode/internal/secrets"
)

var (
	errUnbound     = errors.New("request body holds a placeholder for a secret that may not go to this host")
	errUnscannable = errors.New("response uses a content encoding KryptCode cannot read, and this request carried a secret")
)

// swapState tracks which secrets a request used and which placeholders
// showed up where they may not be used: for a host the secret is not bound
// to, or in a part of the request the secret is not allowed in.
type swapState struct {
	mu         sync.Mutex
	det        *secrets.Replacer
	hostBound  map[string]bool
	used       map[string]bool
	unbound    map[string]bool
	wrongPlace map[string]bool
	abort      atomic.Bool
	denyUnb    bool
}

func (st *swapState) hit(name string) {
	st.mu.Lock()
	st.used[name] = true
	st.mu.Unlock()
}

// seenIn returns a callback for placeholders found where only the secrets
// in allowed may be swapped.
func (st *swapState) seenIn(allowed map[string]bool) func(string) {
	return func(name string) {
		if allowed[name] {
			return
		}
		st.mu.Lock()
		if st.hostBound[name] {
			st.wrongPlace[name] = true
		} else {
			st.unbound[name] = true
		}
		st.mu.Unlock()
		if st.denyUnb {
			st.abort.Store(true)
		}
	}
}

func names(r *secrets.Replacer) map[string]bool {
	m := map[string]bool{}
	for _, p := range r.Pairs() {
		m[p.Name] = true
	}
	return m
}

func (st *swapState) text(v string, rep *secrets.Replacer) string {
	seen := st.seenIn(names(rep))
	for _, n := range st.det.Contains([]byte(v)) {
		seen(n)
	}
	return rep.ReplaceString(v, st.hit)
}

func (st *swapState) list(m map[string]bool) []string {
	st.mu.Lock()
	defer st.mu.Unlock()
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// guardReader stops a streamed upload the moment an unbound placeholder
// is seen, dropping the chunk that held it.
type guardReader struct {
	src io.Reader
	st  *swapState
}

func (g *guardReader) Read(p []byte) (int, error) {
	if g.st.abort.Load() {
		return 0, errUnbound
	}
	n, err := g.src.Read(p)
	if g.st.abort.Load() {
		return 0, errUnbound
	}
	return n, err
}

type readCloser struct {
	io.Reader
	io.Closer
}

// lazyDecoder creates the decompressor on first read, so an empty body
// (HEAD, 204) with a Content-Encoding header does not fail.
type lazyDecoder struct {
	src  io.ReadCloser
	kind string
	r    io.Reader
	err  error
}

func (l *lazyDecoder) Read(p []byte) (int, error) {
	if l.r == nil && l.err == nil {
		switch l.kind {
		case "gzip", "x-gzip":
			l.r, l.err = gzip.NewReader(l.src)
		case "deflate":
			l.r, l.err = zlib.NewReader(l.src)
		}
		if errors.Is(l.err, io.EOF) {
			return 0, io.EOF
		}
	}
	if l.err != nil {
		return 0, l.err
	}
	return l.r.Read(p)
}

func (l *lazyDecoder) Close() error { return l.src.Close() }

func defaultPort(scheme string) int {
	if scheme == "http" {
		return 80
	}
	return 443
}

func decodeBody(enc string, b []byte, limit int64) ([]byte, bool) {
	var r io.Reader
	var err error
	switch enc {
	case "", "identity":
		return b, true
	case "gzip", "x-gzip":
		r, err = gzip.NewReader(bytes.NewReader(b))
	case "deflate":
		r, err = zlib.NewReader(bytes.NewReader(b))
	default:
		return nil, false
	}
	if err != nil {
		return nil, false
	}
	out, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || int64(len(out)) > limit {
		return nil, false
	}
	return out, true
}

func encodeBody(enc string, b []byte) ([]byte, error) {
	var buf bytes.Buffer
	var w io.WriteCloser
	switch enc {
	case "gzip", "x-gzip":
		w = gzip.NewWriter(&buf)
	case "deflate":
		w = zlib.NewWriter(&buf)
	default:
		return b, nil
	}
	if _, err := w.Write(b); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func escapeQuery(b []byte) []byte { return []byte(url.QueryEscape(string(b))) }
func escapePath(b []byte) []byte  { return []byte(url.PathEscape(string(b))) }

func escaped(r *secrets.Replacer, enc func([]byte) []byte) *secrets.Replacer {
	var ps []secrets.Pair
	for _, p := range r.Pairs() {
		ps = append(ps, secrets.Pair{Name: p.Name, From: p.From, To: enc(p.To)})
	}
	return secrets.NewReplacer(ps)
}

func (s *Server) handleRequest(w http.ResponseWriter, r *http.Request, tgt target, agent string) {
	start := time.Now()
	ev := &audit.Event{Time: start.UTC(), ID: newID(), Agent: agent, Kind: "request", Method: r.Method, Scheme: tgt.scheme, Host: tgt.host, Port: tgt.port}
	ev.Path = r.URL.EscapedPath()
	if len(ev.Path) > 512 {
		ev.Path = ev.Path[:512] + "..."
	}
	if !s.inflight.begin() {
		s.deny(w, ev, http.StatusServiceUnavailable, "shutting_down", "")
		return
	}
	defer s.inflight.end()
	store := s.cfg.Secrets
	redact := store.Redactor()

	hh, hp, err := policy.SplitHostPort(r.Host, defaultPort(tgt.scheme))
	if err != nil || hh != tgt.host || hp != tgt.port {
		s.deny(w, ev, http.StatusMisdirectedRequest, "host_header_mismatch", "")
		return
	}
	if s.isSelf(tgt.host, tgt.port) {
		s.deny(w, ev, http.StatusForbidden, "loop_to_kryptcode", "")
		return
	}
	if tgt.host == DoctorHost {
		s.serveDoctor(w, r, tgt, agent, ev)
		return
	}
	if !policy.ValidMethod(r.Method) {
		s.deny(w, ev, http.StatusBadRequest, "bad_method", "")
		return
	}
	cleaned, ok := policy.CleanPath(r.URL.Path, r.URL.EscapedPath())
	if !ok {
		// An encoded slash (npm asks for /@scope%2fname) is refused only
		// where some rule for this host looks at the path; elsewhere the
		// path cannot change the decision. MCP servers, GraphQL guards and
		// secrets limited to some paths are matched by path, so they keep
		// the strict check.
		esc := r.URL.EscapedPath()
		if !policy.EncodedSlashOnly(r.URL.Path, esc) || !s.cfg.Policy.PathFree(agent, tgt.host, tgt.port) || s.cfg.MCPFor(tgt.host, tgt.port) != nil ||
			s.cfg.GraphQLOnHost(tgt.host, tgt.port) || store.PathScoped(agent, tgt.host, tgt.port) {
			s.deny(w, ev, http.StatusBadRequest, "ambiguous_path", "")
			return
		}
		cleaned = esc
		ev.Notes = append(ev.Notes, "encoded_slash_in_path")
	}
	fullURL := tgt.scheme + "://" + tgt.authority() + r.URL.EscapedPath()
	rc := &RequestContext{Agent: agent, Scheme: tgt.scheme, Host: tgt.host, Port: tgt.port, Method: r.Method, Path: cleaned, URL: fullURL, Event: ev}
	asked := policy.Request{Agent: agent, Method: r.Method, Host: tgt.host, Port: tgt.port, Path: cleaned}
	d := s.cfg.Policy.Decide(asked)
	// A method override (header or _method parameter) can make the server
	// run another method: the rules must hold for that method too.
	var overrides []string
	for _, h := range policy.OverrideHeaders {
		overrides = append(overrides, r.Header.Values(h)...)
	}
	overrides = append(overrides, r.URL.Query()["_method"]...)
	for _, o := range overrides {
		for _, m := range strings.Split(o, ",") {
			m = strings.ToUpper(strings.TrimSpace(m))
			if m == "" {
				continue // an empty override names no method
			}
			if !policy.ValidMethod(m) {
				s.deny(w, ev, http.StatusBadRequest, "bad_method", "")
				return
			}
			ev.Notes = append(ev.Notes, "method_override:"+m)
			d = policy.Stricter(d, s.cfg.Policy.Decide(policy.Request{Agent: agent, Method: m, Host: tgt.host, Port: tgt.port, Path: cleaned}))
		}
	}
	ev.Rule = d.Rule
	if s.onHost != nil {
		s.onHost(asked, d)
	}
	switch d.Action {
	case policy.Deny:
		s.deny(w, ev, http.StatusForbidden, "policy", d.Rule)
		return
	case policy.Ask:
		if s.hooks.Approver == nil {
			s.deny(w, ev, http.StatusForbidden, "needs_approval", d.Rule)
			return
		}
		actx, done := s.approvalContext(r)
		okd, err := s.hooks.Approver.Approve(actx, rc)
		done()
		if err != nil || !okd {
			reason := "not_approved"
			if s.stop.Err() != nil {
				reason = "shutting_down"
			}
			s.deny(w, ev, http.StatusForbidden, reason, d.Rule)
			return
		}
	}
	switch {
	case isWebSocket(r):
		// Compressed frames could not be scanned, so compression is not
		// offered. Messages from the server are scrubbed below.
		r.Header.Del("Sec-WebSocket-Extensions")
	case isUpgrade(r):
		ev.Notes = append(ev.Notes, "upgrade_frames_not_scanned")
	}

	// MCP tool policy, on the body exactly as the agent sent it.
	var mcpLists map[string]bool
	mcpSrv := s.cfg.MCPFor(tgt.host, tgt.port)
	if mcpSrv != nil {
		if mcpLists, ok = s.mcpCheck(w, r, rc, mcpSrv); !ok {
			return
		}
	}
	// GraphQL operations, also on the body as the agent sent it.
	if g := s.cfg.GraphQLFor(tgt.host, tgt.port, cleaned); g != nil {
		if !s.graphqlCheck(w, r, rc, g) {
			return
		}
	}

	// Placeholder swap. A placeholder is swapped only when its secret is
	// bound to this host, allowed for this agent, and allowed in this part
	// of the request. Anywhere else it is left as it is and noted, or the
	// request is refused if the config says unbound_placeholder: deny.
	secure := s.carriesSecrets(tgt)
	empty := secrets.NewReplacer(nil)
	repFor := func(loc secrets.Location, header string) *secrets.Replacer {
		if !secure {
			return empty
		}
		return store.Outbound(agent, tgt.host, tgt.port, cleaned, loc, header)
	}
	st := &swapState{det: store.Detector(), hostBound: map[string]bool{}, used: map[string]bool{}, unbound: map[string]bool{}, wrongPlace: map[string]bool{}, denyUnb: s.cfg.DenyUnbound}
	if secure {
		st.hostBound = store.BoundToHost(agent, tgt.host, tgt.port, cleaned)
	}
	refuseBad := func() bool {
		ub, wp := st.list(st.unbound), st.list(st.wrongPlace)
		if len(ub)+len(wp) == 0 {
			return false
		}
		ev.UnboundPlaceholders = append(append([]string{}, ub...), wp...)
		if !s.cfg.DenyUnbound {
			return false
		}
		reason := "placeholder_for_other_host"
		switch {
		case len(ub) == 0:
			reason = "placeholder_not_allowed_here"
		case !secure && len(store.BoundToHost(agent, tgt.host, tgt.port, cleaned)) > 0:
			reason = "secret_over_plain_http"
		}
		s.deny(w, ev, http.StatusForbidden, reason, d.Rule)
		return true
	}

	if !st.det.Empty() {
		for k, vs := range r.Header {
			if strings.EqualFold(k, "Proxy-Authorization") {
				continue
			}
			rep := repFor(secrets.InHeader, k)
			for i, v := range vs {
				if strings.EqualFold(k, "Authorization") && len(v) > 6 && strings.EqualFold(v[:6], "basic ") {
					if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v[6:])); err == nil {
						// A broker's token cannot go in here, only as a Bearer.
						nv := st.text(string(raw), rep.Without(store.IsDynamic))
						if nv != string(raw) {
							vs[i] = "Basic " + base64.StdEncoding.EncodeToString([]byte(nv))
						}
						continue
					}
				}
				vs[i] = st.text(v, rep)
			}
		}
		if r.URL.RawQuery != "" {
			r.URL.RawQuery = st.text(r.URL.RawQuery, escaped(repFor(secrets.InQuery, ""), escapeQuery))
		}
		esc := r.URL.EscapedPath()
		if nesc := st.text(esc, escaped(repFor(secrets.InPath, ""), escapePath)); nesc != esc {
			if p, err := url.PathUnescape(nesc); err == nil {
				r.URL.Path, r.URL.RawPath = p, nesc
			}
		}
		if refuseBad() {
			return
		}
	}

	// Body.
	if r.Body != nil && r.Body != http.NoBody && !st.det.Empty() {
		bodyRep := repFor(secrets.InBody, "")
		bodySeen := st.seenIn(names(bodyRep))
		enc := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
		limit := s.cfg.MaxBufferedBody
		buf, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
		if err != nil {
			s.deny(w, ev, http.StatusBadRequest, "body_read_error", d.Rule)
			return
		}
		if int64(len(buf)) <= limit {
			_ = r.Body.Close() // fully read above
			body := buf
			if plain, ok := decodeBody(enc, buf, limit); ok {
				for _, n := range st.det.Contains(plain) {
					bodySeen(n)
				}
				if refuseBad() {
					return
				}
				np := bodyRep.Replace(plain, st.hit)
				if !bytes.Equal(np, plain) {
					if body, err = encodeBody(enc, np); err != nil {
						s.deny(w, ev, http.StatusInternalServerError, "body_encode_error", d.Rule)
						return
					}
				}
			} else {
				ev.Notes = append(ev.Notes, "request_body_not_scanned:"+enc)
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
			r.ContentLength = int64(len(body))
			r.TransferEncoding = nil
			r.Header.Del("Content-Length")
		} else {
			ev.Notes = append(ev.Notes, "request_body_streamed")
			orig := r.Body
			rest := io.MultiReader(bytes.NewReader(buf), orig)
			if enc == "" || enc == "identity" {
				det := secrets.NewReader(rest, st.det, bodySeen)
				var rd io.Reader = &guardReader{src: det, st: st}
				if !bodyRep.Empty() {
					rd = secrets.NewReader(rd, bodyRep, st.hit)
					r.ContentLength = -1
					r.Header.Del("Content-Length")
				}
				r.Body = readCloser{rd, orig}
			} else {
				ev.Notes = append(ev.Notes, "request_body_not_scanned:"+enc)
				r.Body = readCloser{rest, orig}
			}
		}
	}

	for _, inj := range s.hooks.Injectors {
		nr, err := inj.Inject(rc, r)
		if err != nil {
			ev.Error = store.RedactString(err.Error())
			reason := "injector_failed"
			var rs Reasoner
			if errors.As(err, &rs) {
				reason = rs.ReasonCode()
			}
			code := http.StatusBadGateway
			if strings.HasPrefix(reason, "placeholder_") || reason == "secret_over_plain_http" || reason == "oauth_agent_not_allowed" {
				code = http.StatusForbidden
			}
			s.deny(w, ev, code, reason, d.Rule)
			return
		}
		if nr != nil {
			r = nr
		}
	}
	for _, u := range rc.Used {
		st.hit(u)
	}
	// With a secret in the request, a server that echoes it could hand it
	// out a few bytes at a time through Range requests, each piece too
	// short to recognize. Ask for the whole response instead.
	if len(st.used) > 0 && (r.Header.Get("Range") != "" || r.Header.Get("If-Range") != "") {
		r.Header.Del("Range")
		r.Header.Del("If-Range")
		ev.Notes = append(ev.Notes, "range_removed")
	}
	// Take the redaction set now: injectors may have just obtained tokens.
	redact = store.Redactor()

	// Let the transport ask for gzip and decode it, so responses can be
	// scanned. Agents get identity encoding back.
	r.Header.Del("Accept-Encoding")

	var hidden *int
	var redactions atomic.Int64
	countHit := func(string) { redactions.Add(1) }
	errStatus, errReason := 0, ""
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = tgt.scheme
			pr.Out.URL.Host = tgt.hostPort()
			pr.Out.Host = tgt.authority()
		},
		Transport:     s.transport,
		FlushInterval: -1,
		ErrorLog:      log.New(io.Discard, "", 0),
		ModifyResponse: func(resp *http.Response) (err error) {
			// Only KryptCode may answer with X-KryptCode-* headers: drop any the
			// server sent, now and in the trailers once they arrive.
			dropOwnHeaders(resp.Header)
			dropOwnHeaders(resp.Trailer)
			defer func() {
				if err == nil && resp.StatusCode != http.StatusSwitchingProtocols {
					resp.Body = &trailerGuard{ReadCloser: resp.Body, resp: resp, red: redact, hit: countHit}
				}
			}()
			for k, vs := range resp.Header {
				for i, v := range vs {
					vs[i] = redact.ReplaceString(v, countHit)
				}
				resp.Header[k] = vs
			}
			if resp.StatusCode == http.StatusSwitchingProtocols {
				if isWebSocket(r) && !redact.Empty() {
					rwc, ok := resp.Body.(io.ReadWriteCloser)
					if !ok {
						return errors.New("upgraded response is not a connection")
					}
					resp.Body = newWSScrubber(rwc, redact, countHit, s.cfg.MaxBufferedBody)
				}
				return nil
			}
			enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
			switch enc {
			case "", "identity":
			case "gzip", "x-gzip", "deflate":
				resp.Body = &lazyDecoder{src: resp.Body, kind: enc}
				resp.Header.Del("Content-Encoding")
				resp.Header.Del("Content-Length")
				resp.ContentLength = -1
			default:
				if len(st.list(st.used)) > 0 {
					errStatus, errReason = http.StatusBadGateway, "response_encoding_unscannable"
					return errUnscannable
				}
				ev.Notes = append(ev.Notes, "response_not_scanned:"+enc)
				return nil
			}
			if len(mcpLists) > 0 && mcpSrv != nil {
				n, err := mcpHide(resp, mcpSrv, agent, mcpLists, s.cfg.MaxBufferedBody)
				if err != nil {
					return err
				}
				hidden = n
			}
			if !redact.Empty() {
				sr := secrets.NewReader(resp.Body, redact, countHit)
				resp.Body = readCloser{sr, sr}
				if r.Method != http.MethodHead {
					resp.Header.Del("Content-Length")
					resp.ContentLength = -1
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			// An upstream failure is not a KryptCode refusal: the request was
			// allowed and the server or network failed. Only KryptCode's own
			// fail-closed stops count as deny.
			code, reason, decision := http.StatusBadGateway, "upstream_error", "allow"
			if errStatus != 0 {
				code, reason, decision = errStatus, errReason, "deny"
			}
			if errors.Is(err, errUnbound) || st.abort.Load() {
				code, reason, decision = http.StatusForbidden, "placeholder_for_other_host", "deny"
				if len(st.list(st.unbound)) == 0 {
					reason = "placeholder_not_allowed_here"
				}
			}
			ev.Decision = decision
			ev.Reason = reason
			ev.Error = store.RedactString(err.Error())
			if s.stop.Err() != nil && r.Context().Err() != nil {
				// Cut at the end of the shutdown grace time: the agent's
				// connection is already gone and gets no reply.
				ev.Reason = "cut_off_at_shutdown"
				return
			}
			s.logf("%s %s://%s%s: %s", r.Method, tgt.scheme, tgt.hostPort(), ev.Path, ev.Error)
			body := map[string]string{"error": "kryptcode: " + ev.Error, "reason": reason, "id": ev.ID}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-KryptCode-Reason", reason)
			if decision == "deny" {
				body["error"], body["detail"] = "blocked by kryptcode", ev.Error
				w.Header().Set("X-KryptCode-Decision", "deny")
			}
			w.WriteHeader(code)
			b, _ := json.Marshal(body)
			_, _ = w.Write(b) // the agent may be gone; nothing else to do
		},
	}
	rec := &recorder{ResponseWriter: w}
	// ReverseProxy aborts the handler with a panic when the response is cut
	// off midway (upstream or agent gone, or shutdown). Write the audit
	// line first, then abort as it would have.
	aborted := false
	func() {
		defer func() {
			if p := recover(); p != nil {
				if p != http.ErrAbortHandler { //nolint:errorlint // ReverseProxy panics with this exact value
					panic(p)
				}
				aborted = true
			}
		}()
		rp.ServeHTTP(rec, r)
	}()
	if aborted {
		defer panic(http.ErrAbortHandler)
		ev.Notes = append(ev.Notes, "response_cut_off")
	}
	if s.stop.Err() != nil && r.Context().Err() != nil {
		ev.Notes = append(ev.Notes, "cut_off_at_shutdown")
	}
	if ev.Decision == "" {
		ev.Decision = "allow"
	}
	ev.Status = rec.status
	ev.BytesToAgent = rec.bytes
	ev.SecretsUsed = st.list(st.used)
	if bad := append(st.list(st.unbound), st.list(st.wrongPlace)...); len(bad) > 0 {
		ev.UnboundPlaceholders = bad
	}
	ev.ResponseRedactions = redactions.Load()
	if hidden != nil && *hidden > 0 {
		ev.Notes = append(ev.Notes, "mcp_tools_hidden:"+strconv.Itoa(*hidden))
	}
	ev.DurationMS = time.Since(start).Milliseconds()
	s.audit.Log(*ev)
}

func isUpgrade(r *http.Request) bool {
	for _, v := range r.Header.Values("Connection") {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), "upgrade") {
				return true
			}
		}
	}
	return false
}

// trailerGuard handles response trailers once they are known: when the body
// ends and again when it is closed (the server's trailers arrive when its
// raw body is fully read, which a decompressor may leave to Close). It drops
// X-KryptCode-* trailers and redacts the rest.
type trailerGuard struct {
	io.ReadCloser
	resp *http.Response
	red  *secrets.Replacer
	hit  func(string)
}

func (t *trailerGuard) Read(p []byte) (int, error) {
	n, err := t.ReadCloser.Read(p)
	if err == io.EOF {
		t.fix()
	}
	return n, err
}

func (t *trailerGuard) Close() error {
	err := t.ReadCloser.Close()
	t.fix()
	return err
}

func (t *trailerGuard) fix() {
	dropOwnHeaders(t.resp.Trailer)
	if t.red.Empty() {
		return
	}
	for k, vs := range t.resp.Trailer {
		for i, v := range vs {
			vs[i] = t.red.ReplaceString(v, t.hit)
		}
		t.resp.Trailer[k] = vs
	}
}

// dropOwnHeaders removes X-KryptCode-* fields in any letter case.
func dropOwnHeaders(h http.Header) {
	for k := range h {
		if len(k) >= len(ownHeaderPrefix) && strings.EqualFold(k[:len(ownHeaderPrefix)], ownHeaderPrefix) {
			delete(h, k)
		}
	}
}

const ownHeaderPrefix = "X-KryptCode-"

// authority is the Host header form: brackets for IPv6, port only when
// it is not the scheme's default.
func (t target) authority() string {
	h := t.host
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	if t.port != defaultPort(t.scheme) {
		h += ":" + strconv.Itoa(t.port)
	}
	return h
}
