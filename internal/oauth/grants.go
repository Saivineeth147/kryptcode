package oauth

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Grant is what Tollgate keeps for one connection after you sign in.
// It never leaves this machine and never reaches an agent.
type Grant struct {
	Connection   string    `json:"connection"`
	RefreshToken string    `json:"refresh_token"`
	Scopes       []string  `json:"scopes,omitempty"`
	DPoPKey      string    `json:"dpop_key,omitempty"` // PEM; refresh tokens of public clients are bound to it
	ObtainedAt   time.Time `json:"obtained_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// ErrNoGrant means nobody has signed in for this connection yet.
var ErrNoGrant = errors.New("not signed in")

func grantPath(dir, name string) string { return filepath.Join(dir, name+".json") }

// LoadGrant reads a grant; it refuses a file others can read.
func LoadGrant(dir, name string) (*Grant, error) {
	p := grantPath(dir, name)
	st, err := os.Stat(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoGrant
	}
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is readable by other users; run: chmod 600 %s", p, p)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var g Grant
	if err := json.Unmarshal(b, &g); err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	if g.RefreshToken == "" {
		return nil, ErrNoGrant
	}
	return &g, nil
}

// SaveGrant writes a grant atomically with mode 0600.
func SaveGrant(dir string, g *Grant) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(g, "", "  ") //nolint:gosec // this file exists to hold the refresh token; written 0600 below
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".grant-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), grantPath(dir, g.Connection))
}
