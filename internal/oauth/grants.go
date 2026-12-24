// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package oauth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/fsutil"
)

// Grant is what KryptCode keeps for one connection after you sign in.
// It never leaves this machine and never reaches an agent.
type Grant struct {
	Connection   string `json:"connection"`
	RefreshToken string `json:"refresh_token,omitempty"`
	// An MCP server may issue no refresh token. Then the access token is
	// kept here, used until it expires, and a new sign-in is needed.
	AccessToken  string    `json:"access_token,omitempty"`
	TokenType    string    `json:"token_type,omitempty"`
	AccessExpiry time.Time `json:"access_token_expires_at,omitempty"`
	Scopes       []string  `json:"scopes,omitempty"`
	DPoPKey      string    `json:"dpop_key,omitempty"` // PEM; refresh tokens of public clients are bound to it
	// Client is set for MCP servers, whose client and endpoints are found
	// at sign-in rather than written in the config.
	Client     *Registration `json:"client,omitempty"`
	ObtainedAt time.Time     `json:"obtained_at"`
	UpdatedAt  time.Time     `json:"updated_at"`
}

// sameSignIn reports whether two grants hold the same tokens.
func (g *Grant) sameSignIn(o *Grant) bool {
	return g.RefreshToken == o.RefreshToken && g.AccessToken == o.AccessToken && g.ObtainedAt.Equal(o.ObtainedAt)
}

// ErrNoGrant means nobody has signed in for this connection yet.
var ErrNoGrant = errors.New("not signed in")

func grantPath(dir, name string) string { return filepath.Join(dir, name+".json") }

// LoadGrant reads a grant; it refuses a file others can read.
func LoadGrant(dir, name string) (*Grant, error) {
	p := grantPath(dir, name)
	if err := fsutil.CheckPrivate(p); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNoGrant
		}
		return nil, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNoGrant
		}
		return nil, err
	}
	var g Grant
	if err := json.Unmarshal(b, &g); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	if g.RefreshToken == "" && g.AccessToken == "" {
		return nil, ErrNoGrant
	}
	return &g, nil
}

// SaveGrant writes a grant atomically with mode 0600.
func SaveGrant(dir string, g *Grant) error {
	if err := fsutil.MkdirPrivate(dir); err != nil {
		return err
	}
	b, err := json.MarshalIndent(g, "", "  ") //nolint:gosec // this file exists to hold the refresh token; written 0600 below
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(grantPath(dir, g.Connection), b, 0o600)
}
