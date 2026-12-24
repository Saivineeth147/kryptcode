// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package oauth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/secrets"
)

// A server that issues no refresh token forgot the saved access token and
// the user signed in again: once the server refuses the old token, the new
// grant file is read without a restart.
func TestRefusedStoredTokenRereadsGrant(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	save := func(tok string) {
		t.Helper()
		now := time.Now()
		if err := SaveGrant(dir, &Grant{Connection: "m", AccessToken: tok, TokenType: "Bearer", AccessExpiry: now.Add(time.Hour), ObtainedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	save("at_old_value")
	b := NewBroker(dir, secrets.NewStore(nil), []Connection{{Name: "m", Placeholder: "kcp_oauth_m", Client: &Client{}, DPoP: DPoPOff, TTL: time.Minute}})
	get := func() string {
		t.Helper()
		tok, _, _, err := b.Token(ctx, "m", "a")
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	if get() != "at_old_value" {
		t.Fatal("first token")
	}
	b.forget("m", "a", "some_other_token") // a refusal of another token changes nothing
	if get() != "at_old_value" {
		t.Fatal("forgot on a refusal of another token")
	}
	b.forget("m", "a", "at_old_value") // the server refused the saved token
	save("at_new_value")               // kryptcode login, while the gateway runs
	if get() != "at_new_value" {
		t.Fatal("new sign-in not picked up")
	}
	// Refused again with no new sign-in: the same file is read again, and
	// the same token tried, until the user signs in.
	b.forget("m", "a", "at_new_value")
	if get() != "at_new_value" {
		t.Fatal("re-read of an unchanged grant")
	}
}

// logout and a refresh in a running gateway at the same moment: whoever comes
// second sees what the first did.
func TestEndAndReplaceGrant(t *testing.T) {
	dir := t.TempDir()
	at := time.Now()
	old := &Grant{Connection: "m", RefreshToken: "rt_old_value", ObtainedAt: at}
	fresh := &Grant{Connection: "m", RefreshToken: "rt_new_value", ObtainedAt: at}
	for range 100 {
		if err := SaveGrant(dir, old); err != nil {
			t.Fatal(err)
		}
		done := make(chan bool)
		go func() {
			changed, err := replaceGrant(dir, old, fresh)
			if err != nil {
				t.Error(err)
			}
			done <- changed
		}()
		newer, err := EndGrant(dir, "m", old)
		if err != nil {
			t.Fatal(err)
		}
		if changed := <-done; changed == (newer != nil) {
			t.Fatalf("refresh saw a change: %v, logout got a newer grant: %v", changed, newer != nil)
		}
		if newer != nil {
			if newer, err = EndGrant(dir, "m", newer); newer != nil || err != nil {
				t.Fatalf("second logout: %v %v", newer, err)
			}
		}
		if _, err := LoadGrant(dir, "m"); !errors.Is(err, ErrNoGrant) {
			t.Fatalf("the sign-in came back: %v", err)
		}
	}
}

func TestAuthParam(t *testing.T) {
	const u = "https://mcp.example/.well-known/oauth-protected-resource"
	for _, c := range []struct{ h, want string }{
		{`Bearer resource_metadata="` + u + `"`, u},
		{`Bearer realm="x", resource_metadata="` + u + `", error="invalid_token"`, u},
		{`Bearer RESOURCE_Metadata="` + u + `"`, u},
		{`Bearer resource_metadata = "` + u + `"`, u},
		{`Bearer resource_metadata=` + u + `, error=x`, u},
		{`Basic realm="a, resource_metadata=\"https://evil.example/\"", Bearer resource_metadata="` + u + `"`, u},
		{`Bearer realm="İİİİ", resource_metadata="` + u + `"`, u},
		{`Bearer xresource_metadata="https://evil.example/"`, ""},
		{`Bearer error_description="resource_metadata=https://evil.example/"`, ""},
		{`Bearer resource_metadata="unterminated`, ""},
		{`Negotiate abc123==, Bearer resource_metadata="` + u + `"`, u},
		{"\xa6resourCe_metAdAtA=", ""},
		{"resource_metadata=", ""},
		{``, ""},
	} {
		if got := authParam(c.h, "resource_metadata"); got != c.want {
			t.Errorf("authParam(%q) = %q, want %q", c.h, got, c.want)
		}
	}
}

func FuzzAuthParam(f *testing.F) {
	f.Add(`Bearer resource_metadata="https://a.example/x", error="x"`)
	f.Add("\xa6resourCe_metAdAtA=") // crashed the earlier parser
	f.Add(`Bearer realm="İİİİ", resource_metadata="https://a.example/"`)
	f.Fuzz(func(t *testing.T, h string) {
		v := authParam(h, "resource_metadata")
		if len(v) > len(h) {
			t.Fatalf("value longer than the header: %q from %q", v, h)
		}
	})
}
