// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/config"

	"github.com/Saivineeth147/kryptcode/internal/oauth"
)

func TestHeaderSwapAndEchoRedacted(t *testing.T) {
	h := newHarness(t, baseConfig)
	req := mustReq(t, "GET", "https://api.example.test/echo", nil)
	req.Header.Set("Authorization", "Bearer kcp_github")
	req.Header.Set("X-Custom", "pre kcp_github post")
	resp, body := h.do(req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d %s", resp.StatusCode, body)
	}
	up := h.seenAt("api.example.test")
	if len(up) != 1 || up[0].Header["Authorization"][0] != "Bearer "+ghSecret || up[0].Header["X-Custom"][0] != "pre "+ghSecret+" post" {
		t.Fatalf("upstream saw %+v", up)
	}
	noSecret(t, "response body", body)
	noSecret(t, "response header", resp.Header.Get("X-Echo-Auth"))
	if resp.Header.Get("X-Echo-Auth") != "Bearer kcp_github" {
		t.Fatalf("echo header %q", resp.Header.Get("X-Echo-Auth"))
	}
	if _, ok := up[0].Header["Proxy-Authorization"]; ok {
		t.Fatal("agent's proxy token leaked upstream")
	}
	ev := h.lastEvent()
	if ev.Decision != "allow" || ev.Agent != "claude-code" || len(ev.SecretsUsed) != 1 || ev.SecretsUsed[0] != "github" || ev.ResponseRedactions == 0 {
		t.Fatalf("event %+v", ev)
	}
}

func TestQueryAndPathSwapAreEscaped(t *testing.T) {
	h := newHarness(t, baseConfig)
	resp, body := h.do(mustReq(t, "GET", "https://other.example.test/keys/kcp_other/info?token=kcp_other&x=1", nil))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d %s", resp.StatusCode, body)
	}
	up := h.seenAt("other.example.test")[0]
	q, _ := url.ParseQuery(up.RawQuery)
	if q.Get("token") != otherSecret || q.Get("x") != "1" {
		t.Fatalf("query %q", up.RawQuery)
	}
	if up.Path != "/keys/"+otherSecret+"/info" {
		t.Fatalf("path %q raw %q", up.Path, up.RawPath)
	}
	// The secret's "/" must not have become a path separator.
	if !strings.Contains(up.RawPath, "%2F") {
		t.Fatalf("raw path not escaped: %q", up.RawPath)
	}
	noSecret(t, "response", body)
}

func TestBodySwapFixedAndChunked(t *testing.T) {
	h := newHarness(t, baseConfig)
	payload := `{"token":"kcp_github","n":1}`
	resp, body := h.do(mustReq(t, "POST", "https://api.example.test/echo", strings.NewReader(payload)))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	up := h.seenAt("api.example.test")[0]
	want := strings.Replace(payload, "kcp_github", ghSecret, 1)
	if up.Body != want || up.Header["Content-Length"] == nil || up.Header["Content-Length"][0] != fmt.Sprint(len(want)) {
		t.Fatalf("upstream body %q headers %v", up.Body, up.Header["Content-Length"])
	}
	noSecret(t, "response", body)

	// Chunked upload (unknown length).
	pr, pw := io.Pipe()
	go func() {
		for _, part := range []string{`{"token":"kcp_`, `git`, `hub","x":2}`} {
			pw.Write([]byte(part))
		}
		pw.Close()
	}()
	resp, _ = h.do(mustReq(t, "POST", "https://api.example.test/echo", pr))
	up = h.seenAt("api.example.test")[1]
	if resp.StatusCode != http.StatusOK || up.Body != `{"token":"`+ghSecret+`","x":2}` {
		t.Fatalf("chunked: status %d body %q", resp.StatusCode, up.Body)
	}
}

func TestCompressedRequestBodies(t *testing.T) {
	h := newHarness(t, baseConfig)
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	w.Write([]byte("key=kcp_github"))
	w.Close()
	req := mustReq(t, "POST", "https://api.example.test/echo", &gz)
	req.Header.Set("Content-Encoding", "gzip")
	resp, body := h.do(req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if up := h.seenAt("api.example.test")[0]; up.Body != "key="+ghSecret {
		t.Fatalf("gzip body upstream %q", up.Body)
	}
	noSecret(t, "response", body)

	// An encoding KryptCode cannot read passes unchanged, and is noted.
	req = mustReq(t, "POST", "https://api.example.test/echo", strings.NewReader("raw kcp_github bytes"))
	req.Header.Set("Content-Encoding", "br")
	h.do(req)
	if up := h.seenAt("api.example.test")[1]; up.Body != "raw kcp_github bytes" {
		t.Fatalf("br body changed: %q", up.Body)
	}
	if ev := h.lastEvent(); !strings.Contains(strings.Join(ev.Notes, ","), "request_body_not_scanned:br") {
		t.Fatalf("notes %v", ev.Notes)
	}
}

func TestBasicAuthPlaceholder(t *testing.T) {
	h := newHarness(t, baseConfig)
	req := mustReq(t, "GET", "https://api.example.test/echo", nil)
	req.SetBasicAuth("x-access-token", "kcp_github")
	resp, body := h.do(req)
	if resp.StatusCode != http.StatusOK {
		t.Fatal(resp.StatusCode)
	}
	got := h.seenAt("api.example.test")[0].Header["Authorization"][0]
	raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(got, "Basic "))
	if string(raw) != "x-access-token:"+ghSecret {
		t.Fatalf("upstream basic auth %q", raw)
	}
	noSecret(t, "response", body)
}

func TestPlaceholderToOtherHostIsRefused(t *testing.T) {
	h := newHarness(t, baseConfig)
	// evil.test is an allowed host, but the github secret is not bound to it.
	cases := []func() *http.Request{
		func() *http.Request {
			r := mustReq(t, "GET", "https://evil.test/echo", nil)
			r.Header.Set("Authorization", "Bearer kcp_github")
			return r
		},
		func() *http.Request { return mustReq(t, "GET", "https://evil.test/echo?k=kcp_github", nil) },
		func() *http.Request {
			return mustReq(t, "POST", "https://evil.test/echo", strings.NewReader(`{"leak":"kcp_github"}`))
		},
	}
	for i, mk := range cases {
		resp, body := h.do(mk())
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "placeholder_for_other_host") {
			t.Fatalf("case %d: status %d body %s", i, resp.StatusCode, body)
		}
	}
	if len(h.seenAt("evil.test")) != 0 {
		t.Fatal("evil.test received a request")
	}
	ev := h.lastEvent()
	if ev.Decision != "deny" || len(ev.UnboundPlaceholders) != 1 || ev.UnboundPlaceholders[0] != "github" {
		t.Fatalf("event %+v", ev)
	}
	// The other secret is bound to claude-code only; codex may not use it.
	cx := h.newClient(&url.URL{Scheme: "http", User: url.UserPassword("codex", agentToken), Host: h.proxyURL.Host}, h.tgCA)
	r := mustReq(t, "GET", "https://other.example.test/echo?t=kcp_other", nil)
	resp, err := cx.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("codex used claude-code's secret: %d", resp.StatusCode)
	}
}

func TestPlaceholderInLargeStreamedBodyToOtherHost(t *testing.T) {
	h := newHarness(t, baseConfig)
	// 3 MB, above the 1 MB buffer limit, placeholder near the end.
	body := bytes.Repeat([]byte("a"), 3<<20)
	copy(body[len(body)-100:], "kcp_github")
	resp, err := h.client.Do(mustReq(t, "POST", "https://evil.test/big-body-count", bytes.NewReader(body)))
	if err == nil {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status %d %s", resp.StatusCode, b)
		}
	}
	// Whatever evil.test got, it never got the real secret (the handler
	// would have counted it), and the audit shows the refusal.
	for _, e := range h.seenAt("evil.test") {
		noSecret(t, "evil upstream", e.Body)
	}
	ev := h.lastEvent()
	if ev.Decision != "deny" || ev.Reason != "placeholder_for_other_host" {
		t.Fatalf("event %+v", ev)
	}
}

func TestResponseRedactionForms(t *testing.T) {
	h := newHarness(t, baseConfig)
	// JSON echo escapes < > & in the other secret; that form must go too.
	resp, body := h.do(mustReq(t, "GET", "https://other.example.test/echo?q=kcp_other", nil))
	if resp.StatusCode != http.StatusOK {
		t.Fatal(resp.StatusCode)
	}
	noSecret(t, "json echo", body)

	// gzip response
	req := mustReq(t, "GET", "https://api.example.test/gzip-echo", nil)
	req.Header.Set("Authorization", "Bearer kcp_github")
	req.Header.Set("Accept-Encoding", "gzip")
	resp, body = h.do(req)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Bearer kcp_github") {
		t.Fatalf("gzip echo: %d %q (encoding %q)", resp.StatusCode, body, resp.Header.Get("Content-Encoding"))
	}
	noSecret(t, "gzip echo", body)

	// server-sent events with the secret split across flushes
	req = mustReq(t, "GET", "https://api.example.test/sse", nil)
	req.Header.Set("Authorization", "Bearer kcp_github")
	_, body = h.do(req)
	if !strings.Contains(body, "Bearer kcp_github") || !strings.Contains(body, "data: done") {
		t.Fatalf("sse body %q", body)
	}
	noSecret(t, "sse", body)
}

func TestUnreadableResponseEncodingFailsClosedOnlyWithSecrets(t *testing.T) {
	h := newHarness(t, baseConfig)
	req := mustReq(t, "GET", "https://api.example.test/br-echo", nil)
	req.Header.Set("Authorization", "Bearer kcp_github")
	resp, body := h.do(req)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "response_encoding_unscannable") {
		t.Fatalf("status %d %s", resp.StatusCode, body)
	}
	noSecret(t, "br response", body)
	resp, _ = h.do(mustReq(t, "GET", "https://api.example.test/br-echo", nil))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("no-secret br: %d", resp.StatusCode)
	}
}

func TestRedirectsAreNotFollowedByKryptCode(t *testing.T) {
	h := newHarness(t, baseConfig)
	noFollow := *h.client
	noFollow.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req := mustReq(t, "GET", "https://api.example.test/redirect", nil)
	req.Header.Set("Authorization", "Bearer kcp_github")
	resp, err := noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound || !strings.Contains(loc, "kcp_github") {
		t.Fatalf("status %d location %q", resp.StatusCode, loc)
	}
	noSecret(t, "location", loc)
	if len(h.seenAt("evil.test")) != 0 {
		t.Fatal("kryptcode followed the redirect")
	}
	// An agent that follows it carries only the placeholder, which is refused.
	req = mustReq(t, "GET", "https://api.example.test/redirect", nil)
	req.Header.Set("Authorization", "Bearer kcp_github")
	resp, _ = h.do(req)
	if resp.StatusCode != http.StatusForbidden || len(h.seenAt("evil.test")) != 0 {
		t.Fatalf("followed redirect: status %d, evil saw %d", resp.StatusCode, len(h.seenAt("evil.test")))
	}
	// Redirect to a host with no allow rule: the tunnel is refused.
	_, err = h.client.Do(mustReq(t, "GET", "https://api.example.test/redirect-blocked", nil))
	if err == nil || h.wasDialed("blocked.test") {
		t.Fatalf("redirect to blocked host: err %v dialed %v", err, h.wasDialed("blocked.test"))
	}
}

func TestDeniedHostsPathsMethods(t *testing.T) {
	h := newHarness(t, baseConfig)
	_, err := h.client.Get("https://blocked.test/")
	if err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Fatalf("blocked host: %v", err)
	}
	if h.wasDialed("blocked.test") {
		t.Fatal("blocked host was contacted")
	}
	if ev := h.lastEvent(); ev.Kind != "tunnel" || ev.Reason != "host_not_allowed" {
		t.Fatalf("event %+v", ev)
	}
	resp, _ := h.do(mustReq(t, "GET", "https://api.example.test/admin/users", nil))
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-KryptCode-Reason") != "policy" {
		t.Fatalf("admin path: %d", resp.StatusCode)
	}
	if ev := h.lastEvent(); ev.Rule != "deny-admin" {
		t.Fatalf("rule %q", ev.Rule)
	}
	resp, _ = h.do(mustReq(t, "DELETE", "https://api.example.test/repos/x", nil))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("delete: %d", resp.StatusCode)
	}
	for _, p := range []string{"/ok/../admin/users", "/ok/..%2Fadmin", "/ok//admin", "/ok/%2e%2e/admin"} {
		resp, _ = h.do(mustReq(t, "GET", "https://api.example.test"+p, nil))
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s: status %d", p, resp.StatusCode)
		}
	}
	resp, _ = h.do(mustReq(t, "GET", "https://ask.example.test/", nil))
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-KryptCode-Reason") != "needs_approval" {
		t.Fatalf("ask: %d %q", resp.StatusCode, resp.Header.Get("X-KryptCode-Reason"))
	}
	if len(h.seenAt("api.example.test")) != 0 {
		t.Fatal("a denied request reached upstream")
	}
}

func TestIPv6AndHostCasing(t *testing.T) {
	h := newHarness(t, baseConfig)
	resp, body := h.do(mustReq(t, "GET", "https://[::1]:8443/echo", nil))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("ipv6: %d %s", resp.StatusCode, body)
	}
	req := mustReq(t, "GET", "https://API.Example.TEST/echo", nil)
	req.Header.Set("Authorization", "Bearer kcp_github")
	resp, body = h.do(req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("casing: %d %s", resp.StatusCode, body)
	}
	up := h.seenAt("api.example.test")
	if len(up) != 1 || up[0].Header["Authorization"][0] != "Bearer "+ghSecret {
		t.Fatalf("casing upstream %+v", up)
	}
	// Wildcard subdomain binding, mixed case.
	req = mustReq(t, "GET", "https://RAW.GitHubUserContent.test/echo", nil)
	req.Header.Set("Authorization", "token kcp_github")
	resp, _ = h.do(req)
	if resp.StatusCode != http.StatusOK || h.seenAt("raw.githubusercontent.test")[0].Header["Authorization"][0] != "token "+ghSecret {
		t.Fatalf("wildcard: %d", resp.StatusCode)
	}
}

// rawTunnel opens CONNECT host:443 by hand and returns the tunnel.
func rawTunnel(t *testing.T, h *harness, authority string) net.Conn {
	c, err := net.Dial("tcp", h.proxyURL.Host)
	if err != nil {
		t.Fatal(err)
	}
	auth := base64.StdEncoding.EncodeToString([]byte("claude-code:" + agentToken))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", authority, authority, auth)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT %s: %v %v", authority, err, resp)
	}
	return c
}

func TestTunnelIdentityChecks(t *testing.T) {
	h := newHarness(t, baseConfig)
	// SNI for another host inside an api.example.test tunnel: refused.
	c := rawTunnel(t, h, "api.example.test:443")
	tc := tls.Client(c, &tls.Config{ServerName: "evil.test", RootCAs: h.tgCA.Pool()})
	if err := tc.Handshake(); err == nil {
		t.Fatal("SNI mismatch accepted")
	}
	c.Close()

	// Host header for another host inside the tunnel: refused, nothing sent.
	c = rawTunnel(t, h, "api.example.test:443")
	tc = tls.Client(c, &tls.Config{ServerName: "api.example.test", RootCAs: h.tgCA.Pool()})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(tc, "GET /echo HTTP/1.1\r\nHost: evil.test\r\nAuthorization: Bearer kcp_github\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(tc), nil)
	if err != nil || resp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("host mismatch: %v %v", err, resp)
	}
	tc.Close()
	if len(h.seenAt("evil.test")) != 0 || len(h.seenAt("api.example.test")) != 0 {
		t.Fatal("mismatched request was forwarded")
	}

	// A client that does not trust the KryptCode CA fails, and it is logged.
	untrusting := h.newClient(h.proxyURL, nil)
	if _, err := untrusting.Get("https://api.example.test/echo"); err == nil {
		t.Fatal("untrusted CA accepted")
	}
	if ev := h.lastEvent(); ev.Reason != "tls_handshake_failed" {
		t.Fatalf("event %+v", ev)
	}
}

func TestAgentAuth(t *testing.T) {
	h := newHarness(t, baseConfig)
	for _, u := range []*url.URL{
		{Scheme: "http", User: url.UserPassword("claude-code", "wrong"), Host: h.proxyURL.Host},
		{Scheme: "http", User: url.UserPassword("stranger", agentToken), Host: h.proxyURL.Host},
		{Scheme: "http", Host: h.proxyURL.Host},
	} {
		_, err := h.newClient(u, h.tgCA).Get("https://api.example.test/echo")
		if err == nil || !strings.Contains(err.Error(), "Proxy Authentication Required") {
			t.Fatalf("%v: %v", u.User, err)
		}
	}
	if len(h.seenAt("api.example.test")) != 0 {
		t.Fatal("unauthenticated request forwarded")
	}
}

func TestPlainHTTPGetsNoSecrets(t *testing.T) {
	h := newHarness(t, baseConfig+`
  - name: plain-api
    hosts: ["api.example.test:80"]
    action: allow
`)
	req := mustReq(t, "GET", "http://api.example.test/echo", nil)
	req.Header.Set("Authorization", "Bearer kcp_github")
	resp, body := h.do(req)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "secret_over_plain_http") {
		t.Fatalf("status %d %s", resp.StatusCode, body)
	}
	resp, _ = h.do(mustReq(t, "GET", "http://plain.example.test/echo", nil))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("plain without secret: %d", resp.StatusCode)
	}
}

func TestLoopAndHealth(t *testing.T) {
	h := newHarness(t, strings.Replace(baseConfig, "action: ask", "action: ask\n  - name: all-local\n    hosts: [\"127.0.0.1\"]\n    action: allow", 1))
	_, err := h.client.Get("https://" + h.proxyURL.Host + "/")
	if err == nil {
		t.Fatal("loop allowed")
	}
	if ev := h.lastEvent(); ev.Reason != "loop_to_kryptcode" {
		t.Fatalf("event %+v", ev)
	}
	resp, err := http.Get("http://" + h.proxyURL.Host + "/__kryptcode/health")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("health %v %v", err, resp)
	}
}

func TestHugeBodies(t *testing.T) {
	h := newHarness(t, baseConfig)
	// 8 MB request, above the 1 MB buffer, placeholders across the
	// 32 KB read boundary and at the very end.
	body := bytes.Repeat([]byte("b"), 8<<20)
	copy(body[32*1024-4:], "kcp_github")
	copy(body[(1<<20)-3:], "kcp_github")
	copy(body[len(body)-len("kcp_github"):], "kcp_github")
	resp, out := h.do(mustReq(t, "POST", "https://api.example.test/big-body-count", bytes.NewReader(body)))
	wantLen := len(body) + 3*(len(ghSecret)-len("kcp_github"))
	if resp.StatusCode != http.StatusOK || out != fmt.Sprintf("len=%d gh=3 ph=0", wantLen) {
		t.Fatalf("status %d: %s", resp.StatusCode, out)
	}
	// 13 MB streamed response with the secret split across writes.
	req := mustReq(t, "GET", "https://api.example.test/big-response", nil)
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	n, found := 0, 0
	r := bufio.NewReaderSize(resp.Body, 1<<16)
	buf := make([]byte, 1<<16)
	var tail []byte
	for {
		k, err := r.Read(buf)
		n += k
		chunk := append(append([]byte(nil), tail...), buf[:k]...)
		if bytes.Contains(chunk, []byte(ghSecret)) {
			found++
		}
		if len(chunk) > 64 {
			tail = append([]byte(nil), chunk[len(chunk)-64:]...)
		} else {
			tail = chunk
		}
		if err != nil {
			break
		}
	}
	resp.Body.Close()
	if found != 0 || n < 13_000_000 {
		t.Fatalf("big response: %d bytes, secret seen %d times", n, found)
	}
}

func TestConcurrentAgents(t *testing.T) {
	h := newHarness(t, baseConfig)
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			u := "https://api.example.test/echo"
			if i%2 == 1 {
				u = "https://other.example.test/echo?t=kcp_other"
			}
			req, _ := http.NewRequest(http.MethodPost, u, strings.NewReader(fmt.Sprintf(`{"i":%d,"k":"kcp_github"}`, i)))
			req.Header.Set("Authorization", "Bearer kcp_github")
			resp, err := h.client.Do(req)
			if err != nil {
				errs <- err
				return
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			want := 200
			if i%2 == 1 {
				want = 403 // github placeholder to other.example.test
			}
			if resp.StatusCode != want {
				errs <- fmt.Errorf("req %d: %d %s", i, resp.StatusCode, b)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	for _, e := range h.seenAt("other.example.test") {
		var x map[string]any
		json.Unmarshal([]byte(e.Body), &x)
		t.Fatalf("other.example.test got a request with a github placeholder: %v", x)
	}
}

func TestUpstreamFailureIsNotAKryptCodeDenial(t *testing.T) {
	h := newHarness(t, baseConfig)
	h.srv.transport.(oauth.NonceRetry).Base.(*http.Transport).DialContext = func(_ context.Context, _, _ string) (net.Conn, error) {
		return nil, fmt.Errorf("connection refused")
	}
	req := mustReq(t, "GET", "https://api.example.test/echo?k=kcp_github", nil)
	resp, body := h.do(req)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d", resp.StatusCode)
	}
	noSecret(t, "error body", body)
	ev := h.lastEvent()
	if ev.Decision != "allow" || ev.Reason != "upstream_error" || ev.Error == "" {
		t.Fatalf("event %+v", ev)
	}
}

// A secret with default settings is swapped only into auth headers, so an
// agent cannot write it into stored content on a host it is bound to.
func TestDefaultSecretOnlyInAuthHeaders(t *testing.T) {
	h := newHarness(t, baseConfig)
	req := mustReq(t, "GET", "https://api.example.test/echo", nil)
	req.Header.Set("Authorization", "token kcp_strict")
	resp, body := h.do(req)
	if resp.StatusCode != http.StatusOK || h.seenAt("api.example.test")[0].Header["Authorization"][0] != "token "+strictSecret {
		t.Fatalf("auth header: %d %s", resp.StatusCode, body)
	}
	bad := []func() *http.Request{
		func() *http.Request {
			return mustReq(t, "POST", "https://api.example.test/gists", strings.NewReader(`{"files":{"a.txt":{"content":"kcp_strict"}}}`))
		},
		func() *http.Request { return mustReq(t, "GET", "https://api.example.test/search?q=kcp_strict", nil) },
		func() *http.Request { return mustReq(t, "GET", "https://api.example.test/x/kcp_strict", nil) },
		func() *http.Request {
			r := mustReq(t, "GET", "https://api.example.test/echo", nil)
			r.Header.Set("X-Issue-Title", "kcp_strict")
			return r
		},
	}
	for i, mk := range bad {
		resp, body := h.do(mk())
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "placeholder_not_allowed_here") {
			t.Fatalf("case %d: %d %s", i, resp.StatusCode, body)
		}
	}
	if n := len(h.seenAt("api.example.test")); n != 1 {
		t.Fatalf("upstream got %d requests", n)
	}
	// Large streamed body: stopped mid-stream, secret never sent.
	big := bytes.Repeat([]byte("z"), 3<<20)
	copy(big[2<<20:], "kcp_strict")
	if resp, err := h.client.Do(mustReq(t, "POST", "https://api.example.test/big-body-count", bytes.NewReader(big))); err == nil {
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("streamed: %d", resp.StatusCode)
		}
	}
}

func TestResponseTrailersRedacted(t *testing.T) {
	h := newHarness(t, baseConfig)
	req := mustReq(t, "GET", "https://api.example.test/trailer", nil)
	req.Header.Set("Authorization", "Bearer kcp_github")
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	resp.Body.Close()
	got := resp.Trailer.Get("X-Echo-Trailer")
	if got != "Bearer kcp_github" {
		t.Fatalf("trailer %q", got)
	}
}

// On shutdown, a request already sent upstream (inside a tunnel, which
// http.Server.Shutdown does not track) finishes and is audited, and an
// approval still waiting is refused and audited.
func TestShutdownFinishesOpenRequests(t *testing.T) {
	asked := make(chan struct{}, 1)
	h := newHarnessWith(t, func(*harness) string { return baseConfig }, func(*harness, *config.Config) Hooks {
		return Hooks{Approver: approverFunc(func(ctx context.Context, _ *RequestContext) (bool, error) {
			asked <- struct{}{}
			<-ctx.Done() // nobody answers
			return false, ctx.Err()
		})}
	})
	type result struct {
		code   int
		body   string
		reason string
		err    error
	}
	send := func(u string) chan result {
		out := make(chan result, 1)
		go func() {
			req := mustReq(t, "GET", u, nil)
			req.Header.Set("Authorization", "Bearer kcp_github")
			resp, err := h.client.Do(req)
			if err != nil {
				out <- result{err: err}
				return
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			out <- result{code: resp.StatusCode, body: string(b), reason: resp.Header.Get("X-KryptCode-Reason")}
		}()
		return out
	}
	slow := send("https://api.example.test/slow")
	ask := send("https://ask.example.test/x")
	<-asked
	for len(h.seenAt("api.example.test")) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	start := time.Now()
	h.stop()
	r := <-slow
	if r.err != nil || r.code != http.StatusOK || r.body != "slow done" {
		t.Fatalf("open request: %+v", r)
	}
	r = <-ask
	if r.err != nil || r.code != http.StatusForbidden || r.reason != "shutting_down" {
		t.Fatalf("waiting approval: %+v", r)
	}
	select {
	case err := <-h.stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(ShutdownGrace + time.Second):
		t.Fatal("ListenAndServe did not return")
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("shutdown took %s", took)
	}
	var sawSlow, sawAsk bool
	for _, ev := range h.events() {
		sawSlow = sawSlow || (ev.Path == "/slow" && ev.Decision == "allow" && ev.Status == http.StatusOK)
		sawAsk = sawAsk || (ev.Host == "ask.example.test" && ev.Reason == "shutting_down")
	}
	if !sawSlow || !sawAsk {
		t.Fatalf("audit: slow %v, ask %v: %+v", sawSlow, sawAsk, h.events())
	}
	if len(h.seenAt("ask.example.test")) != 0 {
		t.Fatal("refused request reached upstream")
	}
}

// The refusal of an ask that waits when shutdown starts is fully written
// before ListenAndServe returns: the process exits right after, which cuts
// every tunnel.
func TestShutdownAnswersBeforeReturning(t *testing.T) {
	for i := 0; i < 30; i++ {
		asked := make(chan struct{}, 1)
		h := newHarnessWith(t, func(*harness) string { return baseConfig }, func(*harness, *config.Config) Hooks {
			return Hooks{Approver: approverFunc(func(ctx context.Context, _ *RequestContext) (bool, error) {
				asked <- struct{}{}
				<-ctx.Done()
				return false, ctx.Err()
			})}
		})
		type result struct {
			code int
			body string
			err  error
		}
		out := make(chan result, 1)
		go func() {
			req := mustReq(t, "GET", "https://ask.example.test/x", nil)
			req.Header.Set("Authorization", "Bearer kcp_github")
			resp, err := h.client.Do(req)
			if err != nil {
				out <- result{err: err}
				return
			}
			b, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			out <- result{code: resp.StatusCode, body: string(b), err: err}
		}()
		<-asked
		h.stop()
		if err := <-h.stopped; err != nil {
			t.Fatal(err)
		}
		h.srv.closeTunnels() // as the process exiting would
		r := <-out
		if r.err != nil || r.code != http.StatusForbidden || !strings.Contains(r.body, "shutting_down") {
			t.Fatalf("round %d: %+v", i, r)
		}
	}
}

func TestBusyWait(t *testing.T) {
	var b busy
	if !b.wait(0) {
		t.Fatal("zero counter should not wait")
	}
	b.add(2)
	if b.wait(20 * time.Millisecond) {
		t.Fatal("busy counter reported zero")
	}
	go func() { time.Sleep(10 * time.Millisecond); b.add(-1); b.add(-1) }()
	if !b.wait(2 * time.Second) {
		t.Fatal("counter reached zero but wait did not see it")
	}
	b.add(1)
	b.add(-1) // no waiter: nothing to close
	if !b.wait(0) {
		t.Fatal("zero again")
	}
}

// A request still running when the grace time ends is cut off, and its
// audit line is still written.
func TestShutdownCutsAndAuditsAfterGrace(t *testing.T) {
	for _, c := range []struct{ path, note, reason string }{
		{"/very-slow", "cut_off_at_shutdown", ""},               // headers already sent
		{"/hang", "cut_off_at_shutdown", "cut_off_at_shutdown"}, // nothing sent yet
	} {
		t.Run(c.path, func(t *testing.T) { shutdownCut(t, c.path, c.note, c.reason) })
	}
}

func shutdownCut(t *testing.T, path, note, reason string) {
	h := newHarness(t, baseConfig)
	h.srv.grace = 300 * time.Millisecond
	errc := make(chan error, 1)
	go func() {
		resp, err := h.client.Get("https://api.example.test" + path)
		if err == nil {
			_, err = io.ReadAll(resp.Body)
			resp.Body.Close()
		}
		errc <- err
	}()
	for len(h.seenAt("api.example.test")) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	start := time.Now()
	h.stop()
	select {
	case <-h.stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("ListenAndServe did not return")
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("shutdown took %s", took)
	}
	if err := <-errc; err == nil {
		t.Fatal("the cut request looked complete to the agent")
	}
	var found bool
	for _, ev := range h.events() {
		if ev.Path == path {
			found = slices.Contains(ev.Notes, note) && ev.Reason == reason
		}
	}
	if !found {
		t.Fatalf("no audit line marked cut_off_at_shutdown: %+v", h.events())
	}
}

// A response the upstream cuts off midway is still audited.
func TestCutResponseIsAudited(t *testing.T) {
	h := newHarness(t, baseConfig)
	resp, err := h.client.Get("https://api.example.test/cut")
	if err == nil {
		_, err = io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	if err == nil {
		t.Fatal("a cut response looked complete")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		for _, ev := range h.events() {
			if ev.Path == "/cut" && slices.Contains(ev.Notes, "response_cut_off") && ev.Status == http.StatusOK {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no audit line for the cut response: %+v", h.events())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Informational responses skip response redaction in the reverse proxy, so
// they are not passed on at all.
func TestEarlyHintsAreNotPassedOn(t *testing.T) {
	h := newHarness(t, baseConfig)
	var hints []string
	trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, hdr textproto.MIMEHeader) error {
		hints = append(hints, fmt.Sprint(code, hdr))
		return nil
	}}
	req := mustReq(t, "GET", "https://api.example.test/early-hints", nil)
	req.Header.Set("Authorization", "Bearer kcp_github")
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(b) != "body" {
		t.Fatalf("%d %q", resp.StatusCode, b)
	}
	if len(hints) != 0 {
		t.Fatalf("1xx passed on: %v", hints)
	}
	if ev := h.lastEvent(); ev.Status != http.StatusOK {
		t.Fatalf("audit status %d", ev.Status)
	}
}

// By default a placeholder where it may not be swapped goes on unchanged:
// agents carry placeholders in their conversation, which reaches the model
// API in request bodies.
func TestPlaceholdersPassUnchangedByDefault(t *testing.T) {
	h := newHarness(t, strings.Replace(baseConfig, "unbound_placeholder: deny\n", "", 1))
	cases := []struct{ host, body string }{
		{"evil.test", `{"messages":[{"content":"KEY=kcp_github"}]}`},        // not bound to this host
		{"api.example.test", `{"messages":[{"content":"KEY=kcp_strict"}]}`}, // bound, but not allowed in bodies
	}
	for _, c := range cases {
		resp, body := h.do(mustReq(t, "POST", "https://"+c.host+"/echo", strings.NewReader(c.body)))
		var e echo
		if err := json.Unmarshal([]byte(body), &e); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %s", c.host, resp.StatusCode, body)
		}
		if e.Body != c.body {
			t.Errorf("%s: upstream got %q, want it unchanged", c.host, e.Body)
		}
		if ev := h.lastEvent(); ev.Decision != "allow" || len(ev.UnboundPlaceholders) != 1 || len(ev.SecretsUsed) != 0 {
			t.Errorf("%s: event %+v", c.host, ev)
		}
	}
	noSecret(t, "upstream", strings.Join(func() []string {
		var out []string
		for _, e := range append(h.seenAt("evil.test"), h.seenAt("api.example.test")...) {
			out = append(out, e.Body)
		}
		return out
	}(), "\n"))
}

func TestDenyRulesHoldForOtherSpellings(t *testing.T) {
	h := newHarness(t, baseConfig)
	for _, m := range []string{"delete", "Delete", "get"} {
		resp, _ := h.do(mustReq(t, m, "https://api.example.test/repos/x", nil))
		if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("X-KryptCode-Reason") != "bad_method" {
			t.Fatalf("method %q: %d %q", m, resp.StatusCode, resp.Header.Get("X-KryptCode-Reason"))
		}
	}
	for _, p := range []string{"/Admin/users", "/ADMIN", "/admin/", "/admin;x/users", "/adm%69n/users"} {
		resp, _ := h.do(mustReq(t, "GET", "https://api.example.test"+p, nil))
		if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-KryptCode-Reason") != "policy" {
			t.Fatalf("%s: %d %q", p, resp.StatusCode, resp.Header.Get("X-KryptCode-Reason"))
		}
	}
	if len(h.seenAt("api.example.test")) != 0 {
		t.Fatal("a refused request reached upstream")
	}
	resp, _ := h.do(mustReq(t, "GET", "https://api.example.test/adminx", nil))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/adminx: %d", resp.StatusCode)
	}
}

// Method overrides are checked against the rules as the method they name.
func TestMethodOverridesAreChecked(t *testing.T) {
	h := newHarness(t, baseConfig)
	for _, c := range []struct{ hdr, val, query string }{
		{"X-HTTP-Method-Override", "DELETE", ""},
		{"X-HTTP-Method", "delete", ""},
		{"X-Method-Override", "GET, DELETE", ""},
		{"", "", "?_method=DELETE"},
		{"", "", "?a=1&_method=delete"},
	} {
		req := mustReq(t, "POST", "https://api.example.test/repos/x"+c.query, strings.NewReader("{}"))
		if c.hdr != "" {
			req.Header.Set(c.hdr, c.val)
		}
		resp, _ := h.do(req)
		if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-KryptCode-Reason") != "policy" {
			t.Fatalf("%+v: %d %q", c, resp.StatusCode, resp.Header.Get("X-KryptCode-Reason"))
		}
	}
	req := mustReq(t, "POST", "https://api.example.test/repos/x", strings.NewReader("{}"))
	req.Header.Set("X-HTTP-Method-Override", "DEL ETE")
	if resp, _ := h.do(req); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("unreadable override: %d", resp.StatusCode)
	}
	if len(h.seenAt("api.example.test")) != 0 {
		t.Fatal("a refused request reached upstream")
	}
	// An override to an allowed method goes through, unchanged.
	req = mustReq(t, "POST", "https://api.example.test/repos/x", strings.NewReader("{}"))
	req.Header.Set("X-HTTP-Method-Override", "PATCH")
	if resp, body := h.do(req); resp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH override: %d %s", resp.StatusCode, body)
	}
	if up := h.seenAt("api.example.test"); len(up) != 1 || http.Header(up[0].Header).Get("X-HTTP-Method-Override") != "PATCH" {
		t.Fatalf("upstream %+v", up)
	}
}

// With a secret in the request, Range is removed so an echoed secret cannot
// be read back a few bytes at a time; without one it is kept.
func TestRangeRemovedWhenSecretSent(t *testing.T) {
	h := newHarness(t, baseConfig)
	req := mustReq(t, "GET", "https://api.example.test/echo", nil)
	req.Header.Set("Authorization", "Bearer kcp_github")
	req.Header.Set("Range", "bytes=0-9")
	req.Header.Set("If-Range", `"x"`)
	if resp, _ := h.do(req); resp.StatusCode != http.StatusOK {
		t.Fatalf("%d", resp.StatusCode)
	}
	req = mustReq(t, "GET", "https://api.example.test/echo", nil)
	req.Header.Set("Range", "bytes=0-9")
	if resp, _ := h.do(req); resp.StatusCode != http.StatusOK {
		t.Fatalf("%d", resp.StatusCode)
	}
	up := h.seenAt("api.example.test")
	if len(up) != 2 || http.Header(up[0].Header).Get("Range") != "" || http.Header(up[0].Header).Get("If-Range") != "" || http.Header(up[1].Header).Get("Range") != "bytes=0-9" {
		t.Fatalf("upstream saw %+v", up)
	}
	evs := h.events()
	if !slices.Contains(evs[len(evs)-2].Notes, "range_removed") {
		t.Fatalf("not noted: %+v", evs[len(evs)-2])
	}
}

// An empty method override names no method and is ignored.
func TestEmptyMethodOverrideIgnored(t *testing.T) {
	h := newHarness(t, baseConfig)
	req := mustReq(t, "POST", "https://api.example.test/repos/x?_method=", strings.NewReader("{}"))
	req.Header.Set("X-HTTP-Method-Override", "")
	if resp, body := h.do(req); resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
}

func TestEncodedSlashOnPathFreeHost(t *testing.T) {
	h := newHarness(t, baseConfig)
	// npm asks for scoped packages as /@scope%2fname. No rule for
	// other.example.test looks at the path, so it goes through as sent.
	resp, body := h.do(mustReq(t, "GET", "https://other.example.test/@google%2fgemini-cli", nil))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d %s", resp.StatusCode, body)
	}
	up := h.seenAt("other.example.test")
	if len(up) != 1 || !strings.EqualFold(up[0].RawPath, "/@google%2fgemini-cli") {
		t.Fatalf("upstream saw %+v", up)
	}
	if ev := h.lastEvent(); !strings.Contains(strings.Join(ev.Notes, ","), "encoded_slash_in_path") {
		t.Fatalf("event %+v", ev)
	}
	// Still refused: dot segments behind the encoded slash, double
	// encoding, other encoded separators, and any host with a path rule.
	for _, u := range []string{
		"https://other.example.test/a%2f..%2fb",
		"https://other.example.test/a/..%2fb",
		"https://other.example.test/a%252fb",
		"https://other.example.test/a%2f%2e%2e/b",
		"https://other.example.test/a%5cb",
		"https://other.example.test/a%2f/b",
		"https://api.example.test/ok%2fadmin",
		"https://api.example.test/@scope%2fname",
	} {
		resp, _ := h.do(mustReq(t, "GET", u, nil))
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d", u, resp.StatusCode)
		}
	}
	if n := len(h.seenAt("api.example.test")); n != 0 {
		t.Fatalf("%d refused requests reached api.example.test", n)
	}
}
