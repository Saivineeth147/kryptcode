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

// lockGrant keeps login, logout and a refresh in a running gateway apart
// while one of them looks at the grant and changes it.
func lockGrant(dir, name string) (unlock func()) {
	return fsutil.Lock(filepath.Join(dir, name+".lock"))
}

// SaveGrant writes a grant atomically with mode 0600.
func SaveGrant(dir string, g *Grant) error {
	if err := fsutil.MkdirPrivate(dir); err != nil {
		return err
	}
	defer lockGrant(dir, g.Connection)()
	return writeGrant(dir, g)
}

// replaceGrant saves g in place of old. If somebody signed out or in again
// meanwhile, it leaves that as it is and says so.
func replaceGrant(dir string, old, g *Grant) (changed bool, err error) {
	defer lockGrant(dir, g.Connection)()
	if endedBy(LoadGrant(dir, g.Connection))(old) {
		return true, nil
	}
	return false, writeGrant(dir, g)
}

// endedBy tells from what LoadGrant returned whether the sign-in old is over.
// A file that cannot be read just now, which a virus scanner is enough for,
// says nothing about that.
func endedBy(now *Grant, err error) func(old *Grant) bool {
	return func(old *Grant) bool {
		if err != nil {
			return errors.Is(err, ErrNoGrant)
		}
		return !now.sameSignIn(old)
	}
}

// EndGrant removes the grant. If it holds other tokens than g by now, because
// a running gateway refreshed them, it returns that grant and removes nothing.
func EndGrant(dir, name string, g *Grant) (newer *Grant, err error) {
	defer lockGrant(dir, name)()
	if now, err := LoadGrant(dir, name); err == nil && !now.sameSignIn(g) {
		return now, nil
	}
	if err = os.Remove(grantPath(dir, name)); errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	return nil, err
}

func writeGrant(dir string, g *Grant) error {
	b, err := json.MarshalIndent(g, "", "  ") //nolint:gosec // this file exists to hold the refresh token; written 0600 below
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(grantPath(dir, g.Connection), b, 0o600)
}
