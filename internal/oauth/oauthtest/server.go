// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Package oauthtest is a small, strict OAuth 2.0 authorization server and
// API for tests: PKCE, refresh-token rotation, scope narrowing, DPoP with
// nonces, and an API that echoes what it received.
package oauthtest

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Saivineeth147/tollgate/internal/oauth"
)

// Server is the fake authorization server plus API.
type Server struct {
	*httptest.Server
	ClientID, ClientSecret string

	// Behavior switches.
	SupportDPoP         bool // issue DPoP-bound tokens when a proof is sent
	RequireDPoP         bool
	RequireNonceAtToken bool
	RequireNonceAtAPI   bool
	RotateRefresh       bool
	ExpiresIn           int64
	// APIHost is the host name the API expects in htu (the proxy sends it).
	APIHost string

	mu         sync.Mutex
	codes      map[string]codeInfo
	refresh    map[string]rtInfo
	access     map[string]atInfo
	jtis       map[string]bool
	nonce      string
	Refreshes  int
	TokenCalls int
	ScopeAsked []string // scope parameter of each refresh
	APICalls   int
	LastAPI    *http.Request
}

type codeInfo struct {
	challenge, redirect, jkt string
	scopes                   []string
}

type rtInfo struct {
	scopes []string
	jkt    string
	dead   bool
}

type atInfo struct {
	scopes []string
	jkt    string
}

// New starts a TLS server using cfg for its certificate.
func New(cfg *tls.Config) *Server {
	s := &Server{
		ClientID: "client-123", ExpiresIn: 3600, codes: map[string]codeInfo{}, refresh: map[string]rtInfo{},
		access: map[string]atInfo{}, jtis: map[string]bool{}, nonce: "nonce-1", APIHost: "api.oauth.test",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/authorize", s.authorize)
	mux.HandleFunc("/token", s.token)
	mux.HandleFunc("/revoke", s.revoke)
	mux.HandleFunc("/api/", s.api)
	s.Server = httptest.NewUnstartedServer(mux)
	s.TLS = cfg
	s.StartTLS()
	return s
}

func rnd(prefix string) string {
	b := make([]byte, 18)
	rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// IssueRefresh creates a refresh token directly (as if a login happened).
func (s *Server) IssueRefresh(scopes []string, jkt string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	rt := rnd("rt_")
	s.refresh[rt] = rtInfo{scopes: scopes, jkt: jkt}
	return rt
}

// Revoke kills a refresh token.
func (s *Server) Revoke(rt string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.refresh[rt]
	i.dead = true
	s.refresh[rt] = i
}

// RotateNonce makes the current nonce stale.
func (s *Server) RotateNonce() {
	s.mu.Lock()
	s.nonce = rnd("n_")
	s.mu.Unlock()
}

// LiveRefreshTokens lists refresh tokens that still work.
func (s *Server) LiveRefreshTokens() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for k, v := range s.refresh {
		if !v.dead {
			out = append(out, k)
		}
	}
	return out
}

func (s *Server) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != s.ClientID || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		http.Error(w, "bad authorize request", http.StatusBadRequest)
		return
	}
	ru, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || ru.Scheme != "http" || ru.Hostname() != "127.0.0.1" {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	code := rnd("code_")
	s.mu.Lock()
	s.codes[code] = codeInfo{challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"), jkt: q.Get("dpop_jkt"), scopes: strings.Fields(q.Get("scope"))}
	s.mu.Unlock()
	v := url.Values{"code": {code}, "state": {q.Get("state")}}
	http.Redirect(w, r, q.Get("redirect_uri")+"?"+v.Encode(), http.StatusFound)
}

func oerr(w http.ResponseWriter, code int, e string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": e})
}

// checkProof validates a DPoP proof; returns thumbprint, or writes an error.
func (s *Server) checkProof(w http.ResponseWriter, proof, method, htu, ath string, apiSide bool) (string, bool) {
	c, err := VerifyProof(proof)
	if err != nil || c.HTM != method || c.HTU != htu || ath != c.ATH {
		if apiSide {
			w.Header().Set("WWW-Authenticate", `DPoP error="invalid_dpop_proof"`)
			http.Error(w, "bad proof", http.StatusUnauthorized)
		} else {
			oerr(w, 400, "invalid_dpop_proof")
		}
		return "", false
	}
	if d := time.Now().Unix() - c.IAT; d > 60 || d < -60 {
		oerr(w, 400, "invalid_dpop_proof")
		return "", false
	}
	if s.jtis[c.JTI] {
		oerr(w, 400, "invalid_dpop_proof") // replay
		return "", false
	}
	s.jtis[c.JTI] = true
	needNonce := (apiSide && s.RequireNonceAtAPI) || (!apiSide && s.RequireNonceAtToken)
	if needNonce && c.Nonce != s.nonce {
		w.Header().Set("DPoP-Nonce", s.nonce)
		if apiSide {
			w.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
			http.Error(w, "nonce", http.StatusUnauthorized)
		} else {
			oerr(w, 400, "use_dpop_nonce")
		}
		return "", false
	}
	return c.Thumbprint, true
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.TokenCalls++
	if r.Method != http.MethodPost {
		oerr(w, 405, "invalid_request")
		return
	}
	r.ParseForm()
	id, secret, basic := r.BasicAuth()
	if !basic {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if id != s.ClientID || (s.ClientSecret != "" && secret != s.ClientSecret) {
		oerr(w, 401, "invalid_client")
		return
	}
	jkt := ""
	if p := r.Header.Get("DPoP"); p != "" {
		t, ok := s.checkProof(w, p, "POST", "https://"+r.Host+"/token", "", false)
		if !ok {
			return
		}
		jkt = t
	} else if s.RequireDPoP {
		oerr(w, 400, "invalid_dpop_proof")
		return
	}
	bindJKT := ""
	if s.SupportDPoP && jkt != "" {
		bindJKT = jkt
	}
	var scopes []string
	var newRT string
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		ci, ok := s.codes[r.PostForm.Get("code")]
		delete(s.codes, r.PostForm.Get("code"))
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || ci.redirect != r.PostForm.Get("redirect_uri") || base64.RawURLEncoding.EncodeToString(sum[:]) != ci.challenge {
			oerr(w, 400, "invalid_grant")
			return
		}
		if ci.jkt != "" && ci.jkt != jkt {
			oerr(w, 400, "invalid_dpop_proof")
			return
		}
		scopes = ci.scopes
		newRT = rnd("rt_")
		s.refresh[newRT] = rtInfo{scopes: scopes, jkt: bindJKT}
	case "refresh_token":
		rt := r.PostForm.Get("refresh_token")
		info, ok := s.refresh[rt]
		if !ok || info.dead {
			oerr(w, 400, "invalid_grant")
			return
		}
		if info.jkt != "" && info.jkt != jkt {
			oerr(w, 400, "invalid_dpop_proof")
			return
		}
		s.Refreshes++
		s.ScopeAsked = append(s.ScopeAsked, r.PostForm.Get("scope"))
		scopes = info.scopes
		if sc := r.PostForm.Get("scope"); sc != "" {
			have := map[string]bool{}
			for _, x := range info.scopes {
				have[x] = true
			}
			for _, x := range strings.Fields(sc) {
				if !have[x] {
					oerr(w, 400, "invalid_scope")
					return
				}
			}
			scopes = strings.Fields(sc)
		}
		if s.RotateRefresh {
			info.dead = true
			s.refresh[rt] = info
			newRT = rnd("rt_")
			s.refresh[newRT] = rtInfo{scopes: info.scopes, jkt: info.jkt}
		}
	default:
		oerr(w, 400, "unsupported_grant_type")
		return
	}
	at := rnd("at_")
	s.access[at] = atInfo{scopes: scopes, jkt: bindJKT}
	tt := "Bearer"
	if bindJKT != "" {
		tt = "DPoP"
	}
	out := map[string]any{"access_token": at, "token_type": tt, "expires_in": s.ExpiresIn, "scope": strings.Join(scopes, " ")}
	if newRT != "" {
		out["refresh_token"] = newRT
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

func (s *Server) api(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.APICalls++
	s.LastAPI = r
	scheme, tok, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	info, ok := s.access[tok]
	if !ok {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "bad token", http.StatusUnauthorized)
		return
	}
	if info.jkt != "" {
		if scheme != "DPoP" {
			http.Error(w, "DPoP token used as Bearer", http.StatusUnauthorized)
			return
		}
		htu := "https://" + s.APIHost + r.URL.EscapedPath()
		t, ok := s.checkProof(w, r.Header.Get("DPoP"), r.Method, htu, oauth.ATH(tok), true)
		if !ok {
			return
		}
		if t != info.jkt {
			http.Error(w, "proof key does not match token", http.StatusUnauthorized)
			return
		}
	} else if scheme != "Bearer" {
		http.Error(w, "bad scheme", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	// Echo the credential back, like a careless debug endpoint.
	json.NewEncoder(w).Encode(map[string]any{"ok": true, "scopes": info.scopes, "echo_auth": r.Header.Get("Authorization"), "method": r.Method})
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.Method != http.MethodPost || r.ParseForm() != nil || r.PostForm.Get("client_id") != s.ClientID {
		oerr(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	// RFC 7009: unknown tokens are not an error.
	if info, ok := s.refresh[r.PostForm.Get("token")]; ok {
		info.dead = true
		s.refresh[r.PostForm.Get("token")] = info
	}
	w.WriteHeader(http.StatusOK)
}

// RevokeURL is the revocation endpoint.
func (s *Server) RevokeURL() string { return s.URL + "/revoke" }

// TokenURL is the token endpoint.
func (s *Server) TokenURL() string { return s.URL + "/token" }

// AuthURL is the authorization endpoint.
func (s *Server) AuthURL() string { return s.URL + "/authorize" }

// AllTokens lists every access and refresh token ever issued.
func (s *Server) AllTokens() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for k := range s.access {
		out = append(out, k)
	}
	for k := range s.refresh {
		out = append(out, k)
	}
	return out
}
