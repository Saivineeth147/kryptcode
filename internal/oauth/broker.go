// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package oauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/policy"
	"github.com/Saivineeth147/kryptcode/internal/secrets"
)

// DPoP modes.
const (
	DPoPOff      = "off"
	DPoPAuto     = "auto"
	DPoPRequired = "required"
)

// Connection is one configured OAuth connection.
type Connection struct {
	Name           string
	Placeholder    string
	Client         *Client
	Scopes         []string
	AgentScopes    map[string][]string // narrower scopes per agent
	ScopeOnRefresh bool                // provider accepts a narrower scope on refresh
	TTL            time.Duration
	DPoP           string
	ResourceHosts  []policy.HostPattern
	Agents         []string // who may use it; empty = all
}

// ReasonError carries a short reason for the audit log.
type ReasonError struct {
	Reason string
	Err    error
}

func (e *ReasonError) Error() string { return e.Reason + ": " + e.Err.Error() }
func (e *ReasonError) Unwrap() error { return e.Err }

type accessToken struct {
	value  string
	scheme string    // "Bearer" or "DPoP"
	renew  time.Time // replace it from here on
}

type conn struct {
	cfg    Connection
	mu     sync.Mutex // serializes refreshes: providers rotate refresh tokens
	grant  *Grant
	onDisk *Grant // what the grant file held when it was last read or written
	deadRT string // refresh token the server rejected; not retried until the grant file changes
	key    *Key
	tokens map[string]*accessToken // by agent
}

// Broker hands out access tokens and keeps refresh tokens to itself.
type Broker struct {
	dir   string
	store *secrets.Store
	conns map[string]*conn
	now   func() time.Time
	// Skew is how long before expiry a token is replaced.
	Skew time.Duration
}

// NewBroker builds a broker. grantsDir holds the grant files; store gets
// every token the broker sees, so it is scrubbed from responses and logs.
func NewBroker(grantsDir string, store *secrets.Store, conns []Connection) *Broker {
	b := &Broker{dir: grantsDir, store: store, conns: map[string]*conn{}, now: time.Now, Skew: 60 * time.Second}
	for _, c := range conns {
		b.conns[c.Name] = &conn{cfg: c, tokens: map[string]*accessToken{}}
	}
	return b
}

// SetClock replaces the clock (tests).
func (b *Broker) SetClock(now func() time.Time) { b.now = now }

func (c *conn) allows(agent string) bool {
	if len(c.cfg.Agents) == 0 {
		return true
	}
	for _, a := range c.cfg.Agents {
		if a == agent {
			return true
		}
	}
	return false
}

func (c *conn) serves(host string, port int) bool {
	for _, h := range c.cfg.ResourceHosts {
		if h.Match(host, port) {
			return true
		}
	}
	return false
}

// sync looks at the grant file, which kryptcode login and logout change while
// the gateway runs. After a logout, or a new login, it forgets everything that
// came from the sign-in before.
func (b *Broker) sync(c *conn) {
	if c.onDisk == nil {
		return
	}
	if endedBy(LoadGrant(b.dir, c.cfg.Name))(c.onDisk) {
		c.forget()
	}
}

func (c *conn) forget() {
	c.grant, c.onDisk, c.tokens = nil, nil, map[string]*accessToken{}
}

func (b *Broker) loadGrant(c *conn) error {
	if c.grant != nil {
		return nil
	}
	g, err := LoadGrant(b.dir, c.cfg.Name)
	if err != nil {
		if errors.Is(err, ErrNoGrant) {
			return &ReasonError{"oauth_login_needed", fmt.Errorf("run: kryptcode login %s", c.cfg.Name)}
		}
		return &ReasonError{"oauth_grant_unreadable", err}
	}
	b.store.AddRedaction(c.cfg.Name, g.RefreshToken, c.cfg.Placeholder)
	if c.deadRT != "" && g.RefreshToken == c.deadRT {
		return &ReasonError{"oauth_login_needed", fmt.Errorf("the saved sign-in was rejected; run: kryptcode login %s", c.cfg.Name)}
	}
	c.grant, c.onDisk = g, g
	if c.cfg.DPoP != DPoPOff {
		if g.DPoPKey != "" {
			k, err := KeyFromPEM(g.DPoPKey)
			if err != nil {
				return &ReasonError{"oauth_grant_unreadable", err}
			}
			c.key = k
		} else {
			k, err := NewKey()
			if err != nil {
				return err
			}
			c.key = k
		}
	}
	return nil
}

// Token returns a valid access token for this agent on this connection,
// refreshing if needed.
func (b *Broker) Token(ctx context.Context, name, agent string) (value, scheme string, key *Key, err error) {
	c, ok := b.conns[name]
	if !ok {
		return "", "", nil, fmt.Errorf("unknown connection %q", name)
	}
	if !c.allows(agent) {
		return "", "", nil, &ReasonError{"oauth_agent_not_allowed", fmt.Errorf("agent %q may not use %q", agent, name)}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := b.now()
	b.sync(c)
	if t := c.tokens[agent]; t != nil && now.Before(t.renew) {
		return t.value, t.scheme, c.key, nil
	}
	retried := false
again:
	if err := b.loadGrant(c); err != nil {
		return "", "", nil, err
	}
	if c.grant.RefreshToken == "" {
		return b.storedToken(c, now)
	}
	cl := *c.cfg.Client
	if c.grant.Client != nil {
		c.grant.Client.Apply(&cl)
	}
	if cl.Endpoints.TokenURL == "" {
		return "", "", nil, &ReasonError{"oauth_login_needed", fmt.Errorf("the saved sign-in has no token endpoint; run: kryptcode login %s", c.cfg.Name)}
	}
	cl.DPoP = c.key // proofs use real time (Client.Now unset), not the broker's clock
	var scopes []string
	if s, ok := c.cfg.AgentScopes[agent]; ok && c.cfg.ScopeOnRefresh {
		scopes = s
	}
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var tr *TokenResponse
	tr, err = cl.Refresh(rctx, c.grant.RefreshToken, scopes)
	if err != nil {
		var oe *Error
		if errors.As(err, &oe) && (oe.Code == "invalid_grant" || oe.Code == "unauthorized_client" || oe.Code == "invalid_client") {
			// The grant, or the client it was issued to, is dead. Forget it
			// so a new login is picked up instead of retrying a dead token.
			dead := c.grant.RefreshToken
			c.deadRT, c.grant, c.tokens = dead, nil, map[string]*accessToken{}
			if !retried {
				if g, lerr := LoadGrant(b.dir, c.cfg.Name); lerr == nil && g.RefreshToken != dead {
					// Signed in again while KryptCode was running.
					retried = true
					goto again
				}
			}
			return "", "", nil, &ReasonError{"oauth_login_needed", fmt.Errorf("%w; run: kryptcode login %s", err, c.cfg.Name)}
		}
		return "", "", nil, &ReasonError{"oauth_refresh_failed", err}
	}
	b.store.AddRedaction(c.cfg.Name, tr.RefreshToken, c.cfg.Placeholder)
	ng := *c.grant
	if tr.RefreshToken != "" {
		ng.RefreshToken = tr.RefreshToken
	}
	var changed bool
	if ng.RefreshToken == c.onDisk.RefreshToken {
		changed = endedBy(LoadGrant(b.dir, c.cfg.Name))(c.onDisk)
	} else {
		// Rotation: save the new refresh token before using anything else.
		ng.UpdatedAt = now
		if changed, err = replaceGrant(b.dir, c.onDisk, &ng); err != nil {
			// Keep it in memory; the old one is already dead upstream.
			c.grant = &ng
			return "", "", nil, &ReasonError{"oauth_grant_save_failed", err}
		}
		if !changed {
			c.grant, c.onDisk = &ng, &ng
		}
	}
	if changed {
		// Signed out, or in again, during the refresh. What it gave belongs
		// to the old sign-in: end it, and never write it over the new one.
		c.forget()
		b.store.AddRedaction(c.cfg.Name, tr.AccessToken, c.cfg.Placeholder)
		for _, tok := range []string{tr.RefreshToken, tr.AccessToken} {
			if tok != "" {
				_ = cl.Revoke(rctx, tok) // not every provider can
			}
		}
		if !retried {
			retried = true
			goto again
		}
		return "", "", nil, &ReasonError{"oauth_login_needed", fmt.Errorf("the sign-in changed; run: kryptcode login %s", c.cfg.Name)}
	}
	b.store.AddRedaction(c.cfg.Name, tr.AccessToken, c.cfg.Placeholder)
	sch := "Bearer"
	if strings.EqualFold(tr.TokenType, "DPoP") {
		if c.key == nil {
			return "", "", nil, &ReasonError{"oauth_dpop_mismatch", errors.New("server returned a DPoP token but DPoP is off")}
		}
		sch = "DPoP"
	} else if c.cfg.DPoP == DPoPRequired {
		return "", "", nil, &ReasonError{"oauth_dpop_required", fmt.Errorf("server returned token_type %q, not DPoP", tr.TokenType)}
	}
	life := c.cfg.TTL
	if tr.ExpiresIn > 0 {
		if pl := time.Duration(tr.ExpiresIn) * time.Second; life <= 0 || pl < life {
			life = pl
		}
	}
	if life <= 0 {
		life = 15 * time.Minute
	}
	// Renew a short-lived token at three quarters of its life, not a fixed
	// Skew before expiry: with a token that lives under Skew, every request
	// would refresh again.
	c.tokens[agent] = &accessToken{value: tr.AccessToken, scheme: sch, renew: now.Add(life - min(b.Skew, life/4))}
	return tr.AccessToken, sch, c.key, nil
}

// storedTokenMargin is how long before expiry a saved token that cannot be
// refreshed stops being used, so it does not expire in flight.
const storedTokenMargin = 5 * time.Second

// storedToken serves the access token saved at sign-in, for servers that
// issue no refresh token. Every agent gets the same token, so per-agent
// scopes do not apply.
func (b *Broker) storedToken(c *conn, now time.Time) (value, scheme string, key *Key, err error) {
	g := c.grant
	b.store.AddRedaction(c.cfg.Name, g.AccessToken, c.cfg.Placeholder)
	// Nothing can replace this token, so use it until shortly before it
	// expires rather than giving up a full Skew early.
	if !now.Add(min(b.Skew, storedTokenMargin)).Before(g.AccessExpiry) {
		c.grant = nil // read the file again next time, after a new sign-in
		return "", "", nil, &ReasonError{"oauth_login_needed", fmt.Errorf("the server issues no refresh tokens and the saved token has expired; run: kryptcode login %s", c.cfg.Name)}
	}
	sch := "Bearer"
	if strings.EqualFold(g.TokenType, "DPoP") {
		if c.key == nil {
			return "", "", nil, &ReasonError{"oauth_dpop_mismatch", errors.New("saved token is DPoP-bound but DPoP is off")}
		}
		sch = "DPoP"
	} else if c.cfg.DPoP == DPoPRequired {
		return "", "", nil, &ReasonError{"oauth_dpop_required", fmt.Errorf("saved token has type %q, not DPoP", g.TokenType)}
	}
	return g.AccessToken, sch, c.key, nil
}

// Signer re-signs a request's DPoP proof with a server-given nonce.
type Signer func(nonce string) (string, error)

type signerKey struct{}

// SignerFrom returns the re-signer attached to a request, if any.
func SignerFrom(ctx context.Context) (Signer, *Key, string) {
	v, _ := ctx.Value(signerKey{}).(*signerVal)
	if v == nil {
		return nil, nil, ""
	}
	return v.sign, v.key, v.url
}

type signerVal struct {
	sign Signer
	key  *Key
	url  string
}

// Request describes the outgoing request for Inject.
type Request struct {
	Agent  string
	Scheme string
	Host   string
	Port   int
	Method string
	URL    string // full URL as the server sees it
}

// Inject replaces a connection placeholder in Authorization with a real
// access token (and a DPoP proof). It returns the request, possibly with
// a re-signer in its context, and the connection names it used.
func (b *Broker) Inject(r *Request, out *http.Request) (*http.Request, []string, error) {
	var used []string
	for name, c := range b.conns {
		auth := out.Header.Get("Authorization")
		if auth == "" || !strings.Contains(auth, c.cfg.Placeholder) || !c.serves(r.Host, r.Port) {
			continue
		}
		if r.Scheme != "https" {
			return out, nil, &ReasonError{"secret_over_plain_http", errors.New("OAuth tokens are only sent over HTTPS")}
		}
		_, cred, ok := strings.Cut(auth, " ")
		if !ok || strings.TrimSpace(cred) != c.cfg.Placeholder {
			return out, nil, &ReasonError{"placeholder_not_allowed_here", errors.New("OAuth placeholder must be the whole Authorization credential")}
		}
		tok, scheme, key, err := b.Token(out.Context(), name, r.Agent)
		if err != nil {
			return out, nil, err
		}
		out.Header.Set("Authorization", scheme+" "+tok)
		out.Header.Del("DPoP")
		agent := r.Agent
		out = withForget(out, func() { b.forget(name, agent, tok) })
		if scheme == "DPoP" {
			sign := func(nonce string) (string, error) {
				return key.Proof(r.Method, r.URL, tok, nonce, time.Now())
			}
			p, err := sign(key.Nonce(r.URL))
			if err != nil {
				return out, nil, err
			}
			out.Header.Set("DPoP", p)
			out = out.WithContext(context.WithValue(out.Context(), signerKey{}, &signerVal{sign: sign, key: key, url: r.URL}))
		}
		used = append(used, name)
	}
	return out, used, nil
}

type forgetKey struct{}

func withForget(r *http.Request, f func()) *http.Request {
	fs, _ := r.Context().Value(forgetKey{}).([]func())
	return r.WithContext(context.WithValue(r.Context(), forgetKey{}, append(fs[:len(fs):len(fs)], f)))
}

// forget drops a cached access token the server refused, so the next request
// gets a fresh one instead of the same refusal until the token's renewal time.
func (b *Broker) forget(name, agent, tok string) {
	c := b.conns[name]
	c.mu.Lock()
	defer c.mu.Unlock()
	if t := c.tokens[agent]; t != nil && t.value == tok {
		delete(c.tokens, agent)
	}
	// A saved token from a server that issues no refresh tokens cannot be
	// renewed here. Read the grant file again on the next request, so a new
	// kryptcode login is used without a restart.
	if c.grant != nil && c.grant.RefreshToken == "" && c.grant.AccessToken == tok {
		c.grant = nil
	}
}

// NonceRetry wraps a transport: when a DPoP-protected request gets
// 401 with use_dpop_nonce and its body can be replayed, it re-signs with
// the server's nonce and tries once more. It also remembers nonces from
// successful responses, and when the server still answers 401 it drops the
// access token it refused.
type NonceRetry struct{ Base http.RoundTripper }

// RoundTrip sends req, answering one DPoP nonce challenge if needed.
func (t NonceRetry) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.roundTrip(req)
	if err == nil && resp.StatusCode == http.StatusUnauthorized && !strings.Contains(resp.Header.Get("WWW-Authenticate"), "use_dpop_nonce") {
		fs, _ := req.Context().Value(forgetKey{}).([]func())
		for _, f := range fs {
			f()
		}
	}
	return resp, err
}

func (t NonceRetry) roundTrip(req *http.Request) (*http.Response, error) {
	sign, key, u := SignerFrom(req.Context())
	resp, err := t.Base.RoundTrip(req)
	if err != nil || sign == nil {
		return resp, err
	}
	nonce := resp.Header.Get("DPoP-Nonce")
	key.SetNonce(u, nonce)
	if resp.StatusCode != http.StatusUnauthorized || nonce == "" || !strings.Contains(resp.Header.Get("WWW-Authenticate"), "use_dpop_nonce") {
		return resp, nil
	}
	if req.Body != nil && req.Body != http.NoBody && req.GetBody == nil {
		return resp, nil // cannot replay a streamed body; the agent sees the 401
	}
	p, serr := sign(nonce)
	if serr != nil {
		return resp, nil
	}
	r2 := req.Clone(req.Context())
	if req.GetBody != nil {
		body, berr := req.GetBody()
		if berr != nil {
			return resp, nil
		}
		r2.Body = body
	}
	r2.Header.Set("DPoP", p)
	_ = resp.Body.Close() // replaced by the retry's response
	resp2, err := t.Base.RoundTrip(r2)
	if err == nil {
		key.SetNonce(u, resp2.Header.Get("DPoP-Nonce"))
	}
	return resp2, err
}

// ReasonCode lets the proxy log the reason.
func (e *ReasonError) ReasonCode() string { return e.Reason }
