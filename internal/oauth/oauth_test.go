package oauth_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	. "github.com/Saivineeth147/tollgate/internal/oauth"
	"github.com/Saivineeth147/tollgate/internal/oauth/oauthtest"
)

func TestHTU(t *testing.T) {
	cases := map[string]string{
		"https://API.Example.com:443/a/b?x=1#f": "https://api.example.com/a/b",
		"https://example.com":                   "https://example.com/",
		"http://example.com:80/x":               "http://example.com/x",
		"https://example.com:8443/x%2Fy":        "https://example.com:8443/x%2Fy",
		"https://[::1]:8443/x":                  "https://[::1]:8443/x",
	}
	for in, want := range cases {
		got, err := HTU(in)
		if err != nil || got != want {
			t.Errorf("%s: got %q %v want %q", in, got, err, want)
		}
	}
}

func TestProofRoundTripAndTamper(t *testing.T) {
	k, _ := NewKey()
	p, err := k.Proof("post", "https://as.example/token?x=1", "tok", "n1", time.Unix(1700000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	c, err := VerifyProof(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.HTM != "POST" || c.HTU != "https://as.example/token" || c.ATH != ATH("tok") || c.Nonce != "n1" || c.Thumbprint != k.Thumbprint || c.IAT != 1700000000 {
		t.Fatalf("claims %+v", c)
	}
	parts := strings.Split(p, ".")
	other, _ := NewKey()
	p2, _ := other.Proof("GET", "https://evil.example/", "", "", time.Now())
	tampered := parts[0] + "." + strings.Split(p2, ".")[1] + "." + parts[2]
	if _, err := VerifyProof(tampered); err == nil {
		t.Fatal("tampered proof verified")
	}
	// Key survives storage.
	pemText, _ := k.PEM()
	k2, err := KeyFromPEM(pemText)
	if err != nil || k2.Thumbprint != k.Thumbprint {
		t.Fatalf("PEM round trip: %v", err)
	}
	if _, err := KeyFromPEM("junk"); err == nil {
		t.Fatal("junk key accepted")
	}
}

func fake(t *testing.T) (*oauthtest.Server, *http.Client) {
	t.Helper()
	s := oauthtest.New(nil)
	t.Cleanup(s.Close)
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	return s, &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
}

func browser(hc *http.Client) func(string) error {
	return func(u string) error {
		// The browser: follow the authorize redirect to the loopback callback.
		resp, err := hc.Get(u)
		if err != nil {
			return err
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return nil
	}
}

func TestLoginPKCEAndDPoP(t *testing.T) {
	s, hc := fake(t)
	s.SupportDPoP, s.RequireNonceAtToken = true, true
	cl := &Client{HTTP: hc, ClientID: s.ClientID, Endpoints: Endpoints{AuthURL: s.AuthURL(), TokenURL: s.TokenURL()}}
	g, err := Login(context.Background(), LoginParams{Connection: "x", Client: cl, Scopes: []string{"read", "write"}, DPoP: DPoPRequired, Timeout: 10 * time.Second}, browser(hc))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(g.RefreshToken, "rt_") || g.DPoPKey == "" || strings.Join(g.Scopes, " ") != "read write" {
		t.Fatalf("grant %+v", g)
	}
	dir := t.TempDir()
	if err := SaveGrant(dir, g); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(filepath.Join(dir, "x.json"))
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("grant mode %v", st.Mode().Perm())
	}
	g2, err := LoadGrant(dir, "x")
	if err != nil || g2.RefreshToken != g.RefreshToken {
		t.Fatalf("load: %v", err)
	}
	os.Chmod(filepath.Join(dir, "x.json"), 0o644)
	if _, err := LoadGrant(dir, "x"); err == nil {
		t.Fatal("world-readable grant accepted")
	}
	if _, err := LoadGrant(dir, "missing"); err != ErrNoGrant {
		t.Fatalf("missing grant: %v", err)
	}
}

func TestLoginRejectsWrongState(t *testing.T) {
	s, hc := fake(t)
	cl := &Client{HTTP: hc, ClientID: s.ClientID, Endpoints: Endpoints{AuthURL: s.AuthURL(), TokenURL: s.TokenURL()}}
	forged := func(u string) error {
		// An attacker's page hits the callback with its own code and state.
		ru := u[strings.Index(u, "redirect_uri=")+len("redirect_uri="):]
		ru = ru[:strings.Index(ru, "&")]
		ru = strings.NewReplacer("%3A", ":", "%2F", "/").Replace(ru)
		resp, err := hc.Get(ru + "?code=evil&state=wrong")
		if err == nil {
			resp.Body.Close()
		}
		return nil
	}
	_, err := Login(context.Background(), LoginParams{Connection: "x", Client: cl, DPoP: DPoPOff, Timeout: 5 * time.Second}, forged)
	if err == nil || !strings.Contains(err.Error(), "state did not match") {
		t.Fatalf("got %v", err)
	}
}

func TestLoginNeedsRefreshTokenAndRequiredDPoP(t *testing.T) {
	s, hc := fake(t)
	cl := &Client{HTTP: hc, ClientID: s.ClientID, Endpoints: Endpoints{AuthURL: s.AuthURL(), TokenURL: s.TokenURL()}}
	// Server without DPoP support: required mode must refuse the Bearer token.
	_, err := Login(context.Background(), LoginParams{Connection: "x", Client: cl, DPoP: DPoPRequired, Timeout: 5 * time.Second}, browser(hc))
	if err == nil || !strings.Contains(err.Error(), "dpop is required") {
		t.Fatalf("got %v", err)
	}
}

func TestClientErrorsAndNonceRetryOnce(t *testing.T) {
	s, hc := fake(t)
	s.SupportDPoP, s.RequireNonceAtToken = true, true
	k, _ := NewKey()
	rt := s.IssueRefresh([]string{"a", "b"}, "")
	cl := &Client{HTTP: hc, ClientID: s.ClientID, Endpoints: Endpoints{TokenURL: s.TokenURL()}, DPoP: k}
	tr, err := cl.Refresh(context.Background(), rt, []string{"a"})
	if err != nil || tr.TokenType != "DPoP" || tr.Scope != "a" {
		t.Fatalf("refresh: %+v %v", tr, err)
	}
	if _, err := cl.Refresh(context.Background(), rt, []string{"c"}); err == nil || !strings.Contains(err.Error(), "invalid_scope") {
		t.Fatalf("wider scope: %v", err)
	}
	if _, err := cl.Refresh(context.Background(), "rt_unknown", nil); err == nil || !strings.Contains(err.Error(), "invalid_grant") {
		t.Fatalf("unknown rt: %v", err)
	}
	bad := *cl
	bad.ClientID = "nope"
	if _, err := bad.Refresh(context.Background(), rt, nil); err == nil || !strings.Contains(err.Error(), "invalid_client") {
		t.Fatalf("bad client: %v", err)
	}
}
