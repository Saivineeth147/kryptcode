// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Package proxy is the gateway: a local HTTP proxy that agents send all
// traffic through. It checks each request against policy, swaps
// placeholders for real secrets on the way out, removes secrets from
// whatever comes back, and writes an audit line for every decision.
package proxy

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/audit"
	"github.com/Saivineeth147/kryptcode/internal/ca"
	"github.com/Saivineeth147/kryptcode/internal/config"
	"github.com/Saivineeth147/kryptcode/internal/oauth"
	"github.com/Saivineeth147/kryptcode/internal/policy"
)

// Server is the gateway.
type Server struct {
	cfg       *config.Config
	ca        *ca.CA
	audit     *audit.Logger
	transport http.RoundTripper
	hooks     Hooks
	logger    *log.Logger

	exposed     func() error
	exposedMu   sync.Mutex
	exposedAt   time.Time // when exposedLast was found
	exposedLast ExposedReport

	// onHost and onTool, if set, are told what the rules decided. Explain
	// uses them; a running gateway leaves them nil.
	onHost func(policy.Request, policy.Decision)
	onTool func(server string, d policy.Decision)

	selfAddrs map[string]bool // host:port forms of our own listener

	// stop ends when shutdown starts: pending approvals give up, and new
	// requests (also inside open tunnels) are refused.
	stop     context.Context
	stopNow  context.CancelFunc
	inflight inflight
	grace    time.Duration // ShutdownGrace, shorter in tests

	tunnelsMu sync.Mutex
	tunnels   map[net.Conn]bool // open CONNECT tunnels, closed at the end of the grace time

	// answering counts tunnels with a request being read, handled or
	// answered. A request leaves inflight before its answer is fully written,
	// so shutdown waits for these too, or the process could exit while the
	// last answers (such as a refusal of a waiting ask) are still unsent.
	answering busy
}

// busy is a counter that can be waited on until it is zero.
type busy struct {
	mu   sync.Mutex
	n    int
	zero chan struct{} // closed when n reaches 0; nil when nobody waits
}

func (b *busy) add(d int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.n += d
	if b.n == 0 && b.zero != nil {
		close(b.zero)
		b.zero = nil
	}
}

// wait reports whether the counter reached zero within d.
func (b *busy) wait(d time.Duration) bool {
	b.mu.Lock()
	if b.n == 0 {
		b.mu.Unlock()
		return true
	}
	if b.zero == nil {
		b.zero = make(chan struct{})
	}
	z := b.zero
	b.mu.Unlock()
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-z:
		return true
	case <-t.C:
		return false
	}
}

func (s *Server) trackTunnel(c net.Conn, open bool) {
	s.tunnelsMu.Lock()
	defer s.tunnelsMu.Unlock()
	if open {
		s.tunnels[c] = true
	} else {
		delete(s.tunnels, c)
	}
}

// closeTunnels cuts every open tunnel, so the requests still running in
// them end (and write their audit lines) before the process exits.
func (s *Server) closeTunnels() {
	s.tunnelsMu.Lock()
	defer s.tunnelsMu.Unlock()
	for c := range s.tunnels {
		_ = c.Close()
	}
}

// inflight counts requests being handled, including those inside CONNECT
// tunnels, which http.Server.Shutdown does not wait for.
type inflight struct {
	mu      sync.Mutex
	n       int
	closing bool
	idle    chan struct{} // closed once closing and n == 0
}

func (f *inflight) begin() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closing {
		return false
	}
	f.n++
	return true
}

func (f *inflight) end() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n--
	if f.closing && f.n == 0 {
		close(f.idle)
	}
}

// close stops new requests and returns a channel closed when none is left.
func (f *inflight) close() <-chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closing {
		f.closing = true
		f.idle = make(chan struct{})
		if f.n == 0 {
			close(f.idle)
		}
	}
	return f.idle
}

// Options configure a Server.
type Options struct {
	Config    *config.Config
	CA        *ca.CA
	Audit     *audit.Logger
	Transport http.RoundTripper // nil: a default transport
	Hooks     Hooks
	Logger    *log.Logger // nil: discard
	// Exposed, if set, says which running program shows a secret where an
	// agent inside the lock could read it, or returns nil. See ExposedPath.
	Exposed func() error
}

// New builds a server.
func New(o Options) *Server {
	s := &Server{cfg: o.Config, ca: o.CA, audit: o.Audit, transport: o.Transport, hooks: o.Hooks, logger: o.Logger, exposed: o.Exposed}
	if s.transport == nil {
		s.transport = DefaultTransport(o.Config)
	}
	// DPoP nonce challenges from APIs are answered here, once per request.
	s.transport = oauth.NonceRetry{Base: s.transport}
	if s.logger == nil {
		s.logger = log.New(io.Discard, "", 0)
	}
	s.selfAddrs = map[string]bool{}
	s.stop, s.stopNow = context.WithCancel(context.Background())
	s.grace = ShutdownGrace
	s.tunnels = map[net.Conn]bool{}
	return s
}

// approvalContext is r's context, also ended when shutdown starts, so an
// approval still waiting then is refused (and audited) rather than cut.
func (s *Server) approvalContext(r *http.Request) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancelCause(r.Context())
	stopWatch := context.AfterFunc(s.stop, func() { cancel(ErrShuttingDown) })
	return ctx, func() { stopWatch(); cancel(nil) }
}

// ErrShuttingDown is the cause of an approval context that ended because
// KryptCode is stopping.
var ErrShuttingDown = errors.New("kryptcode is stopping")

// DefaultTransport is the outbound transport: system roots, optional
// upstream proxy, HTTP/2 where the server offers it.
func DefaultTransport(c *config.Config) *http.Transport {
	t := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if c != nil && c.UpstreamProxy != nil {
		t.Proxy = http.ProxyURL(c.UpstreamProxy)
	}
	return t
}

// NoteListenAddr tells the server its own address, so it can refuse
// requests that would loop back to itself.
func (s *Server) NoteListenAddr(addr string) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return
	}
	hosts := []string{host}
	if ip := net.ParseIP(host); ip != nil && (ip.IsLoopback() || ip.IsUnspecified()) {
		hosts = append(hosts, "127.0.0.1", "::1", "localhost")
	}
	for _, h := range hosts {
		if n, err := policy.NormalizeHost(h); err == nil {
			s.selfAddrs[n+"|"+port] = true
		}
	}
}

func (s *Server) isSelf(host string, port int) bool {
	return s.selfAddrs[fmt.Sprintf("%s|%d", host, port)]
}

func newID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) logf(format string, a ...any) {
	s.logger.Print(s.cfg.Secrets.RedactString(fmt.Sprintf(format, a...)))
}

// identify works out which agent is calling from Proxy-Authorization.
func (s *Server) identify(r *http.Request) (string, bool) {
	h := r.Header.Get("Proxy-Authorization")
	if h == "" {
		if s.cfg.RequireAgentAuth {
			return "", false
		}
		return "unknown", true
	}
	const prefix = "basic "
	if len(h) < len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h[len(prefix):]))
	if err != nil {
		return "", false
	}
	name, pass, _ := strings.Cut(string(raw), ":")
	if u, err := url.PathUnescape(name); err == nil {
		name = u
	}
	if p, err := url.PathUnescape(pass); err == nil {
		pass = p
	}
	if len(s.cfg.Agents) == 0 {
		if s.cfg.RequireAgentAuth {
			return "", false
		}
		if name == "" || len(name) > 64 {
			return "unknown", true
		}
		return name, true
	}
	ag, ok := s.cfg.Agents[name]
	if !ok {
		return "", false
	}
	if ag.Token != "" && subtle.ConstantTimeCompare([]byte(ag.Token), []byte(pass)) != 1 {
		return "", false
	}
	return name, true
}

// ServeHTTP handles requests arriving at the proxy port.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect && !r.URL.IsAbs() {
		if r.URL.Path == "/__kryptcode/health" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true}`)
			return
		}
		http.Error(w, "kryptcode: this is a proxy; set HTTPS_PROXY to use it", http.StatusBadRequest)
		return
	}
	agent, ok := s.identify(r)
	if !ok {
		s.audit.Log(audit.Event{Time: time.Now().UTC(), ID: newID(), Agent: "?", Kind: kindOf(r), Host: r.Host, Decision: "deny", Reason: "agent_auth_failed"})
		w.Header().Set("Proxy-Authenticate", `Basic realm="kryptcode"`)
		http.Error(w, "kryptcode: unknown agent or wrong token", http.StatusProxyAuthRequired)
		return
	}
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r, agent)
		return
	}
	// Plain-HTTP proxy request (absolute URI).
	if r.URL.Scheme != "http" {
		s.deny(w, &audit.Event{Time: time.Now().UTC(), ID: newID(), Agent: agent, Kind: "request", Host: r.URL.Host, Method: r.Method}, http.StatusBadRequest, "unsupported_scheme", "")
		return
	}
	host, port, err := policy.SplitHostPort(r.URL.Host, 80)
	if err != nil {
		s.deny(w, &audit.Event{Time: time.Now().UTC(), ID: newID(), Agent: agent, Kind: "request", Host: r.URL.Host, Method: r.Method}, http.StatusBadRequest, "bad_host", "")
		return
	}
	s.handleRequest(w, r, target{scheme: "http", host: host, port: port}, agent)
}

func kindOf(r *http.Request) string {
	if r.Method == http.MethodConnect {
		return "tunnel"
	}
	return "request"
}

type target struct {
	scheme string
	host   string
	port   int
}

func (t target) hostPort() string { return net.JoinHostPort(t.host, fmt.Sprint(t.port)) }

// tunnelRefusal says why no tunnel to host:port may be opened, or "".
func (s *Server) tunnelRefusal(agent, host string, port int) string {
	switch {
	case s.isSelf(host, port):
		return "loop_to_kryptcode"
	case !s.cfg.Policy.HostReachable(agent, host, port) && (host != DoctorHost || port != 443):
		return "host_not_allowed"
	}
	return ""
}

// carriesSecrets reports whether requests to tgt may hold real secrets.
func (s *Server) carriesSecrets(tgt target) bool {
	return tgt.scheme == "https" || s.cfg.SecretsOverPlainHTTP
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request, agent string) {
	start := time.Now()
	ev := &audit.Event{Time: start.UTC(), ID: newID(), Agent: agent, Kind: "tunnel", Host: r.Host}
	host, port, err := policy.SplitHostPort(r.Host, 443)
	if err != nil {
		s.deny(w, ev, http.StatusBadRequest, "bad_host", "")
		return
	}
	ev.Host, ev.Port = host, port
	if reason := s.tunnelRefusal(agent, host, port); reason != "" {
		s.deny(w, ev, http.StatusForbidden, reason, "")
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "kryptcode: cannot hijack", http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = conn.Close()
		return
	}
	tgt := target{scheme: "https", host: host, port: port}
	bc := &bufConn{Conn: conn, r: brw.Reader}
	// Wait at most 30s for the client's first byte, then clear the deadline.
	if conn.SetReadDeadline(time.Now().Add(30*time.Second)) != nil {
		_ = conn.Close()
		return
	}
	first, err := bc.r.Peek(1)
	if err != nil || conn.SetReadDeadline(time.Time{}) != nil {
		_ = conn.Close()
		return
	}
	var inner net.Conn = bc
	if first[0] == 0x16 { // TLS handshake record
		tc := tls.Server(bc, &tls.Config{
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
			GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if hello.ServerName != "" {
					sni, err := policy.NormalizeHost(hello.ServerName)
					if err != nil || sni != host {
						return nil, fmt.Errorf("SNI %q does not match tunnel host %q", hello.ServerName, host)
					}
				}
				return s.ca.Leaf(host)
			},
		})
		hctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		err := tc.HandshakeContext(hctx)
		cancel()
		if err != nil {
			ev.Decision = "deny"
			ev.Reason = "tls_handshake_failed"
			ev.Error = err.Error()
			ev.DurationMS = time.Since(start).Milliseconds()
			s.audit.Log(*ev)
			s.logf("tunnel to %s: TLS handshake failed (does the agent trust the KryptCode CA?): %v", tgt.hostPort(), err)
			_ = tc.Close()
			return
		}
		inner = tc
	} else {
		tgt.scheme = "http"
	}
	s.trackTunnel(inner, true)
	defer s.trackTunnel(inner, false)
	var (
		mu     sync.Mutex
		active bool
	)
	setActive := func(on bool) {
		mu.Lock()
		defer mu.Unlock()
		if on != active {
			active = on
			if on {
				s.answering.add(1)
			} else {
				s.answering.add(-1)
			}
		}
	}
	defer setActive(false)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.handleRequest(w, r, tgt, agent)
		}),
		// Idle comes once an answer is fully written.
		ConnState: func(_ net.Conn, st http.ConnState) {
			setActive(st == http.StateActive)
		},
		ReadHeaderTimeout: 60 * time.Second,
		IdleTimeout:       120 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	_ = srv.Serve(newOneConnListener(inner)) // returns once the tunnel closes
}

// deny writes a refusal and logs it.
func (s *Server) deny(w http.ResponseWriter, ev *audit.Event, code int, reason, rule string) {
	ev.Decision = "deny"
	ev.Reason = reason
	ev.Rule = rule
	ev.Status = code
	ev.DurationMS = time.Since(ev.Time).Milliseconds()
	s.audit.Log(*ev)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-KryptCode-Decision", "deny")
	w.Header().Set("X-KryptCode-Reason", reason)
	w.WriteHeader(code)
	body := map[string]string{"error": "blocked by kryptcode", "reason": reason, "rule": rule, "id": ev.ID}
	if ev.Error != "" {
		body["detail"] = ev.Error // already redacted
	}
	b, _ := json.Marshal(body)
	_, _ = w.Write(b) // the agent may be gone; nothing else to do
}

// ShutdownGrace is how long open requests get to finish once shutdown starts.
const ShutdownGrace = 5 * time.Second

// ListenAndServe runs the proxy until ctx ends. Then it stops taking
// requests, refuses approvals still waiting, and gives open requests (also
// those inside tunnels) up to ShutdownGrace to finish and be audited.
func (s *Server) ListenAndServe(ctx context.Context, ln net.Listener) error {
	s.NoteListenAddr(ln.Addr().String())
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 60 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		deadline := time.Now().Add(s.grace)
		s.stopNow()
		idle := s.inflight.close()
		sctx, cancel := context.WithDeadline(context.WithoutCancel(ctx), deadline)
		defer cancel()
		if srv.Shutdown(sctx) != nil {
			_ = srv.Close()
		}
		select {
		case <-idle:
			// let the last answers inside tunnels finish writing
			s.answering.wait(time.Until(deadline) + time.Second)
			return
		case <-sctx.Done():
		}
		// Out of time: cut what is left, and give the cut requests a moment
		// to write their audit lines.
		_ = srv.Close()
		s.closeTunnels()
		select {
		case <-idle:
			s.logf("requests still open at the end of the grace time were cut off")
		case <-time.After(time.Second):
			s.logf("requests still open at the end of the grace time were cut off; some may be missing from the audit log")
		}
	}()
	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		<-done
		return nil
	}
	return err
}
