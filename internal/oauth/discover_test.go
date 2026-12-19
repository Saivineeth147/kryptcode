// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package oauth_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Saivineeth147/tollgate/internal/oauth"
	"github.com/Saivineeth147/tollgate/internal/secrets"
)

func TestMCPDiscoverRegisterLoginRefresh(t *testing.T) {
	ctx := context.Background()
	for _, challenge := range []bool{true, false} {
		s, hc := fake(t)
		s.Resource = s.MCPURL()
		s.NoChallenge = !challenge // without the 401 hint, the well-known path is used

		d, err := oauth.Discover(ctx, hc, s.MCPURL())
		if err != nil {
			t.Fatalf("challenge=%v: %v", challenge, err)
		}
		if d.Issuer != s.URL || d.TokenURL != s.TokenURL() || d.RegistrationURL != s.URL+"/register" || strings.Join(d.Scopes, " ") != "mcp:read mcp:write" {
			t.Fatalf("discovery %+v", d)
		}

		g, err := oauth.Login(ctx, oauth.LoginParams{
			Connection: "m", Client: &oauth.Client{HTTP: hc}, Scopes: d.Scopes, DPoP: oauth.DPoPOff, Timeout: 10 * time.Second,
			Register: func(ctx context.Context, redirect string) (*oauth.Registration, error) {
				return oauth.Register(ctx, hc, d, redirect)
			},
		}, browser(hc))
		if err != nil {
			t.Fatal(err)
		}
		if g.Client == nil || g.Client.ClientID != s.ClientID || !strings.HasPrefix(g.Client.ClientID, "dyn_") || g.Client.Resource != s.MCPURL() {
			t.Fatalf("grant client %+v", g.Client)
		}
		if len(s.Registered) != 1 || !strings.HasPrefix(s.Registered[0], "http://127.0.0.1:") {
			t.Fatalf("registered %v", s.Registered)
		}

		// The broker uses the client saved with the grant, and sends the
		// resource on refresh (the fake refuses it otherwise).
		dir := t.TempDir()
		if err := oauth.SaveGrant(dir, g); err != nil {
			t.Fatal(err)
		}
		b := oauth.NewBroker(dir, secrets.NewStore(nil), []oauth.Connection{{
			Name: "m", Placeholder: "tgp_oauth_m", Client: &oauth.Client{HTTP: hc}, DPoP: oauth.DPoPOff, TTL: 15 * time.Minute,
		}})
		tok, _, _, err := b.Token(ctx, "m", "claude-code")
		if err != nil || !strings.HasPrefix(tok, "at_") {
			t.Fatalf("token %q: %v", tok, err)
		}

		// Logout revokes with the saved client.
		cl := &oauth.Client{HTTP: hc}
		g.Client.Apply(cl)
		if err := cl.Revoke(ctx, g.RefreshToken); err != nil {
			t.Fatalf("revoke: %v", err)
		}
	}
}

func TestMCPDiscoverRefusesMismatches(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		set  func(k *serverKnobs)
		want string
	}{
		{"metadata for another resource", func(k *serverKnobs) { k.prm = "https://evil.test/mcp" }, "metadata is for"},
		{"another issuer", func(k *serverKnobs) { k.issuer = "https://evil.test" }, "names issuer"},
	}
	for _, c := range cases {
		s, hc := fake(t)
		s.Resource = s.MCPURL()
		k := &serverKnobs{}
		c.set(k)
		s.PRMResource, s.Issuer = k.prm, k.issuer
		if _, err := oauth.Discover(ctx, hc, s.MCPURL()); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
	}
	for _, r := range []string{"http://mcp.example.test/mcp", "ftp://x/mcp", "https://user@x/mcp", "not a url"} {
		if _, err := oauth.Discover(ctx, nil, r); err == nil {
			t.Errorf("resource %q accepted", r)
		}
	}
	if _, err := oauth.Register(ctx, nil, &oauth.Discovery{}, "http://127.0.0.1:1/callback"); err == nil {
		t.Error("registration without an endpoint accepted")
	}
}

type serverKnobs struct{ prm, issuer string }

func TestBrokerNeedsEndpoints(t *testing.T) {
	s, hc := fake(t)
	dir := t.TempDir()
	if err := oauth.SaveGrant(dir, &oauth.Grant{Connection: "m", RefreshToken: s.IssueRefresh(nil, "")}); err != nil {
		t.Fatal(err)
	}
	b := oauth.NewBroker(dir, secrets.NewStore(nil), []oauth.Connection{{Name: "m", Placeholder: "tgp_oauth_m", Client: &oauth.Client{HTTP: hc}, DPoP: oauth.DPoPOff, TTL: time.Hour}})
	_, _, _, err := b.Token(context.Background(), "m", "a")
	var re *oauth.ReasonError
	if !errors.As(err, &re) || re.ReasonCode() != "oauth_login_needed" {
		t.Fatalf("err = %v", err)
	}
}
