// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/config"
	"github.com/Saivineeth147/kryptcode/internal/oauth"
	"github.com/Saivineeth147/kryptcode/internal/oauth/oauthtest"
)

type oauthEnv struct {
	*harness
	as     *oauthtest.Server
	broker *oauth.Broker
	grants string
}

// newOAuthHarness starts the proxy with one OAuth connection "gh" backed
// by the fake server. dpopMode is off, auto or required.
func newOAuthHarness(t *testing.T, dpopMode string, tweak func(*oauthtest.Server)) *oauthEnv {
	e := &oauthEnv{}
	cfgFn := func(h *harness) string {
		ipLeaf, err := h.upCA.Leaf("127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		// Certificates covers connections by IP (no SNI); GetCertificate
		// covers the API host name the proxy dials.
		e.as = oauthtest.New(&tls.Config{
			Certificates:   []tls.Certificate{*ipLeaf},
			GetCertificate: func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) { return h.upCA.Leaf(hi.ServerName) },
		})
		t.Cleanup(e.as.Close)
		if tweak != nil {
			tweak(e.as)
		}
		h.routes["api.oauth.test"] = e.as.Listener.Addr().String()
		return baseConfig + fmt.Sprintf(`
  - name: oauth-api
    hosts: [api.oauth.test]
    action: allow
oauth:
  - name: gh
    provider: generic
    client_id: %s
    auth_url: %s
    token_url: %s
    scopes: [read, write]
    resource_hosts: [api.oauth.test]
    dpop: %s
    agents:
      - name: claude-code
      - name: codex
        scopes: [read]
`, e.as.ClientID, e.as.AuthURL(), e.as.TokenURL(), dpopMode)
	}
	hooksFn := func(h *harness, cfg *config.Config) Hooks {
		pool := x509.NewCertPool()
		pool.AddCert(h.upCA.Cert)
		hc := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
		e.grants = filepath.Join(h.dir, "grants")
		e.broker = oauth.NewBroker(e.grants, cfg.Secrets, oauth.FromConfig(cfg.OAuth, hc))
		return Hooks{Injectors: []Injector{BrokerInjector{Broker: e.broker}}}
	}
	e.harness = newHarnessWith(t, cfgFn, hooksFn)
	// Runs before the harness's own log check: add every issued token to it.
	t.Cleanup(func() { e.extra = append(e.extra, e.as.AllTokens()...) })
	return e
}

func (e *oauthEnv) signIn(t *testing.T, withKey bool) string {
	t.Helper()
	g := &oauth.Grant{Connection: "gh", Scopes: []string{"read", "write"}, ObtainedAt: time.Now()}
	jkt := ""
	if withKey {
		k, _ := oauth.NewKey()
		g.DPoPKey, _ = k.PEM()
		jkt = k.Thumbprint
	}
	g.RefreshToken = e.as.IssueRefresh([]string{"read", "write"}, jkt)
	if err := oauth.SaveGrant(e.grants, g); err != nil {
		t.Fatal(err)
	}
	return g.RefreshToken
}

func (e *oauthEnv) call(t *testing.T, agent, method, path, auth string, body io.Reader) (*http.Response, string) {
	t.Helper()
	c := e.client
	if agent != "claude-code" {
		u := *e.proxyURL
		u.User = nil
		u.User = urlUser(agent)
		c = e.newClient(&u, e.tgCA)
	}
	req := mustReq(t, method, "https://api.oauth.test"+path, body)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestOAuthBearerTokenNeverReachesAgent(t *testing.T) {
	e := newOAuthHarness(t, "auto", nil)
	rt := e.signIn(t, false)
	resp, body := e.call(t, "claude-code", "GET", "/api/repos", "Bearer kcp_oauth_gh", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"echo_auth":"Bearer kcp_oauth_gh"`) {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
	if strings.Contains(body, "at_") || strings.Contains(body, rt) {
		t.Fatalf("a real token reached the agent: %s", body)
	}
	// Second call uses the cached token: no second refresh.
	e.call(t, "claude-code", "GET", "/api/repos", "Bearer kcp_oauth_gh", nil)
	if e.as.Refreshes != 1 || e.as.APICalls != 2 {
		t.Fatalf("refreshes %d api calls %d", e.as.Refreshes, e.as.APICalls)
	}
	if ev := e.lastEvent(); ev.Decision != "allow" || strings.Join(ev.SecretsUsed, ",") != "gh" {
		t.Fatalf("event %+v", ev)
	}
}

func TestOAuthScopesPerAgent(t *testing.T) {
	e := newOAuthHarness(t, "auto", nil)
	e.signIn(t, false)
	_, full := e.call(t, "claude-code", "GET", "/api/x", "Bearer kcp_oauth_gh", nil)
	_, narrow := e.call(t, "codex", "GET", "/api/x", "token kcp_oauth_gh", nil)
	if !strings.Contains(full, `"scopes":["read","write"]`) || !strings.Contains(narrow, `"scopes":["read"]`) {
		t.Fatalf("full %s narrow %s", full, narrow)
	}
	if strings.Join(e.as.ScopeAsked, "|") != "|read" {
		t.Fatalf("scope asked %q", e.as.ScopeAsked)
	}
}

func TestOAuthRotationUnderConcurrency(t *testing.T) {
	e := newOAuthHarness(t, "auto", func(s *oauthtest.Server) { s.RotateRefresh = true })
	e.signIn(t, false)
	var wg sync.WaitGroup
	errs := make(chan string, 40)
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			agent := "claude-code"
			if i%2 == 1 {
				agent = "codex"
			}
			resp, body := e.call(t, agent, "GET", fmt.Sprintf("/api/%d", i), "Bearer kcp_oauth_gh", nil)
			if resp.StatusCode != http.StatusOK {
				errs <- fmt.Sprintf("%d: %d %s", i, resp.StatusCode, body)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	if e.as.Refreshes != 2 {
		t.Fatalf("refreshes %d, want one per agent", e.as.Refreshes)
	}
	live := e.as.LiveRefreshTokens()
	g, err := oauth.LoadGrant(e.grants, "gh")
	if err != nil || len(live) != 1 || g.RefreshToken != live[0] {
		t.Fatalf("saved grant is not the live refresh token: %v live=%v", err, live)
	}
}

func TestOAuthExpiryRefreshesBeforeUse(t *testing.T) {
	for _, tc := range []struct {
		name      string
		expiresIn int64
		renewAt   time.Duration // Skew 60s, or a quarter of the life if shorter
	}{
		{"long-lived", 600, 540 * time.Second},
		{"two minutes", 120, 90 * time.Second},
		{"shorter than the skew", 40, 30 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newOAuthHarness(t, "auto", func(s *oauthtest.Server) { s.ExpiresIn = tc.expiresIn })
			e.signIn(t, false)
			start := time.Now()
			now := start
			e.broker.SetClock(func() time.Time { return now })
			for _, d := range []time.Duration{0, time.Second, tc.renewAt - time.Second} {
				now = start.Add(d)
				e.call(t, "claude-code", "GET", "/api/a", "Bearer kcp_oauth_gh", nil)
			}
			if e.as.Refreshes != 1 {
				t.Fatalf("refreshed before renewal time: %d", e.as.Refreshes)
			}
			now = start.Add(tc.renewAt + time.Second)
			if resp, body := e.call(t, "claude-code", "GET", "/api/a", "Bearer kcp_oauth_gh", nil); resp.StatusCode != http.StatusOK {
				t.Fatalf("after renewal time: %d %s", resp.StatusCode, body)
			}
			if e.as.Refreshes != 2 {
				t.Fatalf("did not refresh at renewal time: %d", e.as.Refreshes)
			}
		})
	}
}

func TestOAuthRevokedGrantStopsCleanly(t *testing.T) {
	e := newOAuthHarness(t, "auto", nil)
	rt := e.signIn(t, false)
	e.as.Revoke(rt)
	for i := 0; i < 3; i++ {
		resp, body := e.call(t, "claude-code", "GET", "/api/a", "Bearer kcp_oauth_gh", nil)
		if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "oauth_login_needed") {
			t.Fatalf("attempt %d: %d %s", i, resp.StatusCode, body)
		}
	}
	if e.as.Refreshes != 0 || e.as.TokenCalls != 1 {
		t.Fatalf("token endpoint called %d times for a dead sign-in, want 1", e.as.TokenCalls)
	}
	// A new sign-in (new grant file) is picked up without a restart.
	e.signIn(t, false)
	if resp, _ := e.call(t, "claude-code", "GET", "/api/a", "Bearer kcp_oauth_gh", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("after new login: %d", resp.StatusCode)
	}
}

func TestOAuthNotSignedIn(t *testing.T) {
	e := newOAuthHarness(t, "auto", nil)
	resp, body := e.call(t, "claude-code", "GET", "/api/a", "Bearer kcp_oauth_gh", nil)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "oauth_login_needed") || !strings.Contains(body, "kryptcode login gh") {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
}

func TestOAuthDPoPWithNonceChallenges(t *testing.T) {
	e := newOAuthHarness(t, "required", func(s *oauthtest.Server) {
		s.SupportDPoP, s.RequireNonceAtToken, s.RequireNonceAtAPI = true, true, true
	})
	e.signIn(t, true)
	resp, body := e.call(t, "claude-code", "POST", "/api/issues", "Bearer kcp_oauth_gh", strings.NewReader(`{"title":"x"}`))
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"echo_auth":"DPoP kcp_oauth_gh"`) {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	// The nonce is remembered: a stale one is answered again, once.
	e.as.RotateNonce()
	if resp, body = e.call(t, "claude-code", "GET", "/api/again", "Bearer kcp_oauth_gh", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("after nonce change: %d %s", resp.StatusCode, body)
	}
}

func TestOAuthDPoPStreamedBodyCannotRetry(t *testing.T) {
	e := newOAuthHarness(t, "required", func(s *oauthtest.Server) {
		s.SupportDPoP, s.RequireNonceAtAPI = true, true
	})
	e.signIn(t, true)
	big := strings.Repeat("q", 2<<20) // above the 1 MB buffer: streamed
	resp, _ := e.call(t, "claude-code", "POST", "/api/upload", "Bearer kcp_oauth_gh", strings.NewReader(big))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestOAuthDPoPRequiredButServerGivesBearer(t *testing.T) {
	e := newOAuthHarness(t, "required", nil)
	e.signIn(t, true)
	resp, body := e.call(t, "claude-code", "GET", "/api/a", "Bearer kcp_oauth_gh", nil)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "oauth_dpop_required") {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	if e.as.APICalls != 0 {
		t.Fatal("API was called with a Bearer token")
	}
}

func TestOAuthPlaceholderOutOfPlace(t *testing.T) {
	e := newOAuthHarness(t, "auto", nil)
	e.signIn(t, false)
	cases := []struct {
		agent, url, auth, body, reason string
	}{
		{"claude-code", "https://api.example.test/echo", "Bearer kcp_oauth_gh", "", "placeholder_for_other_host"},
		{"claude-code", "https://api.oauth.test/api/x", "", `{"t":"kcp_oauth_gh"}`, "placeholder_not_allowed_here"},
		{"claude-code", "https://api.oauth.test/api/x", "Bearer kcp_oauth_gh extra", "", "placeholder_not_allowed_here"},
		{"strangers-agent", "", "", "", ""},
	}
	for i, c := range cases[:3] {
		var b io.Reader
		if c.body != "" {
			b = strings.NewReader(c.body)
		}
		req := mustReq(t, "POST", c.url, b)
		if c.auth != "" {
			req.Header.Set("Authorization", c.auth)
		}
		resp, err := e.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), c.reason) {
			t.Fatalf("case %d: %d %s", i, resp.StatusCode, body)
		}
	}
	if e.as.APICalls != 0 || e.as.Refreshes != 0 {
		t.Fatalf("server was contacted: api %d refresh %d", e.as.APICalls, e.as.Refreshes)
	}
}

// A sign-in made while KryptCode runs is used on the first request that finds
// the old one dead, and a server that forgot the client asks for a new login.
func TestOAuthDeadSignInSwitchesToNewOne(t *testing.T) {
	e := newOAuthHarness(t, "auto", func(s *oauthtest.Server) { s.ExpiresIn = 120 })
	old := e.signIn(t, false)
	start := time.Now()
	now := start
	e.broker.SetClock(func() time.Time { return now })
	e.call(t, "claude-code", "GET", "/api/a", "Bearer kcp_oauth_gh", nil)
	e.signIn(t, false)
	e.as.Revoke(old)
	now = start.Add(time.Hour)
	if resp, body := e.call(t, "claude-code", "GET", "/api/a", "Bearer kcp_oauth_gh", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("new sign-in not used: %d %s", resp.StatusCode, body)
	}

	e.as.ClientID = "forgotten" // the server lost its client registrations
	now = now.Add(time.Hour)
	for i := 0; i < 2; i++ {
		resp, body := e.call(t, "claude-code", "GET", "/api/a", "Bearer kcp_oauth_gh", nil)
		if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "oauth_login_needed") {
			t.Fatalf("attempt %d: %d %s", i, resp.StatusCode, body)
		}
	}
}

// When the API refuses a cached access token, the agent sees that 401 once
// and the next request gets a fresh token.
func TestOAuthRefusedTokenIsReplaced(t *testing.T) {
	for _, dpop := range []string{"off", "auto"} {
		t.Run(dpop, func(t *testing.T) {
			e := newOAuthHarness(t, dpop, nil)
			e.signIn(t, dpop != "off")
			e.call(t, "claude-code", "GET", "/api/a", "Bearer kcp_oauth_gh", nil)
			e.as.ForgetAccessTokens()
			if resp, _ := e.call(t, "claude-code", "GET", "/api/a", "Bearer kcp_oauth_gh", nil); resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("refused token: got %d", resp.StatusCode)
			}
			if resp, body := e.call(t, "claude-code", "GET", "/api/a", "Bearer kcp_oauth_gh", nil); resp.StatusCode != http.StatusOK {
				t.Fatalf("next request kept the refused token: %d %s", resp.StatusCode, body)
			}
			if e.as.Refreshes != 2 {
				t.Fatalf("refreshes %d, want 2", e.as.Refreshes)
			}
		})
	}
}

// kryptcode logout deletes the grant file. A gateway that runs meanwhile must
// not go on with the tokens it holds, and above all not write the file again
// when the server gives it a new refresh token.
func TestOAuthLogoutWhileRunning(t *testing.T) {
	e := newOAuthHarness(t, "auto", func(s *oauthtest.Server) { s.RotateRefresh = true })
	e.signIn(t, false)
	call := func(agent string) (int, string) {
		t.Helper()
		resp, body := e.call(t, agent, "GET", "/api/a", "Bearer kcp_oauth_gh", nil)
		return resp.StatusCode, body
	}
	if code, body := call("claude-code"); code != http.StatusOK {
		t.Fatalf("signed in: %d %s", code, body)
	}
	file := filepath.Join(e.grants, "gh.json")
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	for _, agent := range []string{"codex", "claude-code"} { // one needs a refresh, one has a token
		if code, body := call(agent); code != http.StatusBadGateway || !strings.Contains(body, "oauth_login_needed") {
			t.Fatalf("%s after logout: %d %s", agent, code, body)
		}
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatalf("the sign-in came back: %v", err)
	}
	e.signIn(t, false)
	if code, body := call("claude-code"); code != http.StatusOK {
		t.Fatalf("signed in again: %d %s", code, body)
	}
}

// The same while a refresh is under way: what it gives is dropped.
func TestOAuthLogoutAndLoginDuringRefresh(t *testing.T) {
	for _, again := range []bool{false, true} {
		e := newOAuthHarness(t, "auto", func(s *oauthtest.Server) { s.RotateRefresh = true })
		e.signIn(t, false)
		file := filepath.Join(e.grants, "gh.json")
		var fresh string
		e.as.OnRefresh = func() {
			e.as.OnRefresh = nil
			if err := os.Remove(file); err != nil {
				t.Error(err)
			}
			if again {
				fresh = "rt_of_the_new_login_0123456789"
				g := &oauth.Grant{Connection: "gh", ObtainedAt: time.Now(), RefreshToken: e.as.AddRefresh(fresh, []string{"read", "write"})}
				if err := oauth.SaveGrant(e.grants, g); err != nil {
					t.Error(err)
				}
			}
		}
		resp, body := e.call(t, "claude-code", "GET", "/api/a", "Bearer kcp_oauth_gh", nil)
		_, err := os.Stat(file)
		if again && (resp.StatusCode != http.StatusOK || err != nil) || !again && (resp.StatusCode != http.StatusBadGateway || !os.IsNotExist(err)) {
			t.Errorf("signed in again %v: %d %s, file: %v", again, resp.StatusCode, body, err)
		}
		if live := e.as.LiveRefreshTokens(); again && slices.Contains(live, fresh) {
			t.Error("the new sign-in was not used")
		}
	}
}

// A grant file that cannot be read for a moment is no logout: the sign-in goes
// on, and the new refresh token is saved.
func TestOAuthGrantUnreadableDuringRefresh(t *testing.T) {
	e := newOAuthHarness(t, "auto", func(s *oauthtest.Server) { s.RotateRefresh = true })
	e.signIn(t, false)
	e.as.OnRefresh = func() {
		e.as.OnRefresh = nil
		if err := os.WriteFile(filepath.Join(e.grants, "gh.json"), []byte("{"), 0o600); err != nil {
			t.Error(err)
		}
	}
	for _, agent := range []string{"claude-code", "codex"} { // each needs a refresh
		if resp, body := e.call(t, agent, "GET", "/api/a", "Bearer kcp_oauth_gh", nil); resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d %s", agent, resp.StatusCode, body)
		}
	}
	g, err := oauth.LoadGrant(e.grants, "gh")
	if err != nil || !slices.Contains(e.as.LiveRefreshTokens(), g.RefreshToken) {
		t.Fatalf("saved sign-in: %v", err)
	}
}

// A broker's token goes nowhere but behind a Bearer. In Basic the placeholder
// is passed on, and the audit log must not say that the token was used.
func TestOAuthPlaceholderInBasic(t *testing.T) {
	e := newOAuthHarness(t, "auto", nil)
	e.cfg.DenyUnbound = false
	e.signIn(t, false)
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:kcp_oauth_gh"))
	e.call(t, "claude-code", "GET", "/api/a", basic, nil)
	if got := e.as.LastAPI.Header.Get("Authorization"); got != basic {
		t.Fatalf("server got %q", got)
	}
	if ev := e.lastEvent(); len(ev.SecretsUsed) != 0 || strings.Join(ev.UnboundPlaceholders, ",") != "gh" {
		t.Fatalf("event %+v", ev)
	}
	e.cfg.DenyUnbound = true
	if resp, body := e.call(t, "claude-code", "GET", "/api/a", basic, nil); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "placeholder_not_allowed_here") {
		t.Fatalf("deny: %d %s", resp.StatusCode, body)
	}
}
