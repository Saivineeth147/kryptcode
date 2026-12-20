// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package oauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// LoginParams describe one sign-in.
type LoginParams struct {
	Connection   string
	Client       *Client // endpoints, client id and secret
	Scopes       []string
	AuthParams   map[string]string
	DPoP         string // off, auto, required
	RedirectPort int    // 0: any free port
	// Register, if set, picks the client once the redirect URI is known
	// (dynamic registration for MCP servers). It is saved with the grant.
	Register func(ctx context.Context, redirectURI string) (*Registration, error)
	Timeout  time.Duration
}

// Login runs the authorization code flow with PKCE (S256) and a loopback
// redirect (RFC 8252). open is called with the URL the user must visit.
func Login(ctx context.Context, p LoginParams, open func(string) error) (*Grant, error) {
	vb := make([]byte, 32)
	rand.Read(vb)
	verifier := b64.EncodeToString(vb)
	sum := sha256.Sum256([]byte(verifier))
	challenge := b64.EncodeToString(sum[:])
	sb := make([]byte, 16)
	rand.Read(sb)
	state := b64.EncodeToString(sb)

	ln, err := new(net.ListenConfig).Listen(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", p.RedirectPort))
	if err != nil {
		return nil, fmt.Errorf("cannot listen for the sign-in redirect: %w", err)
	}
	defer ln.Close()
	redirect := fmt.Sprintf("http://127.0.0.1:%d/callback", ln.Addr().(*net.TCPAddr).Port)
	cl := *p.Client
	var reg *Registration
	if p.Register != nil {
		if reg, err = p.Register(ctx, redirect); err != nil {
			return nil, err
		}
		reg.Apply(&cl)
	}

	var key *Key
	if p.DPoP != DPoPOff {
		if key, err = NewKey(); err != nil {
			return nil, err
		}
	}
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {cl.ClientID},
		"redirect_uri":          {redirect},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	if len(p.Scopes) > 0 {
		q.Set("scope", strings.Join(p.Scopes, " "))
	}
	if key != nil && p.DPoP == DPoPRequired {
		q.Set("dpop_jkt", key.Thumbprint)
	}
	if cl.Resource != "" {
		q.Set("resource", cl.Resource)
	}
	for k, v := range p.AuthParams {
		q.Set(k, v)
	}
	sep := "?"
	if strings.Contains(cl.Endpoints.AuthURL, "?") {
		sep = "&"
	}
	authURL := cl.Endpoints.AuthURL + sep + q.Encode()

	type result struct {
		code string
		err  error
	}
	done := make(chan result, 1)
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/callback" {
			http.NotFound(w, r)
			return
		}
		rq := r.URL.Query()
		var res result
		switch {
		case subtle.ConstantTimeCompare([]byte(rq.Get("state")), []byte(state)) != 1:
			res.err = errors.New("sign-in state did not match; start again")
		case rq.Get("error") != "":
			res.err = fmt.Errorf("sign-in refused: %s %s", rq.Get("error"), rq.Get("error_description"))
		case rq.Get("code") == "":
			res.err = errors.New("no authorization code in the redirect")
		default:
			res.code = rq.Get("code")
		}
		if res.err != nil {
			http.Error(w, "KryptCode: "+res.err.Error(), http.StatusBadRequest)
		} else {
			fmt.Fprint(w, "KryptCode: got the sign-in. You can close this tab and check the terminal.")
		}
		select {
		case done <- res:
		default:
		}
	})}
	go func() { _ = srv.Serve(ln) }() // returns when Close runs below
	defer srv.Close()

	if err := open(authURL); err != nil {
		return nil, err
	}
	timeout := p.Timeout
	if timeout == 0 {
		timeout = 5 * time.Minute
	}
	var res result
	select {
	case res = <-done:
	case <-time.After(timeout):
		return nil, errors.New("timed out waiting for the browser sign-in")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if res.err != nil {
		return nil, res.err
	}
	cl.DPoP = key
	tr, err := cl.Exchange(ctx, res.code, verifier, redirect)
	if err != nil {
		return nil, err
	}
	if tr.RefreshToken == "" && reg == nil {
		return nil, errors.New("the provider returned no refresh token (GitHub Apps: turn on expiring user tokens; Google: access_type=offline)")
	}
	if p.DPoP == DPoPRequired && !strings.EqualFold(tr.TokenType, "DPoP") {
		return nil, fmt.Errorf("dpop is required but the provider returned token_type %q", tr.TokenType)
	}
	now := time.Now().UTC()
	g := &Grant{Connection: p.Connection, RefreshToken: tr.RefreshToken, Scopes: strings.Fields(tr.Scope), ObtainedAt: now, UpdatedAt: now, Client: reg}
	if tr.RefreshToken == "" {
		// An MCP server without refresh tokens: keep the access token.
		life := time.Duration(tr.ExpiresIn) * time.Second
		if life <= 0 {
			life = time.Hour
		}
		g.AccessToken, g.TokenType, g.AccessExpiry = tr.AccessToken, tr.TokenType, now.Add(life)
	}
	if len(g.Scopes) == 0 {
		g.Scopes = p.Scopes
	}
	if key != nil {
		if g.DPoPKey, err = key.PEM(); err != nil {
			return nil, err
		}
	}
	return g, nil
}
