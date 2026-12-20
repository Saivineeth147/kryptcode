// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package oauth

import (
	"context"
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
	save("at_new_value") // kryptcode login, while the gateway runs
	if get() != "at_old_value" {
		t.Fatal("the grant should stay cached while the server accepts it")
	}
	b.forget("m", "a", "some_other_token") // a refusal of another token changes nothing
	if get() != "at_old_value" {
		t.Fatal("forgot on a refusal of another token")
	}
	b.forget("m", "a", "at_old_value") // the server refused the saved token
	if get() != "at_new_value" {
		t.Fatal("new sign-in not picked up after the old token was refused")
	}
	// Refused again with no new sign-in: the same file is read again, and
	// the same token tried, until the user signs in.
	b.forget("m", "a", "at_new_value")
	if get() != "at_new_value" {
		t.Fatal("re-read of an unchanged grant")
	}
}
