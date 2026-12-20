// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package oauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// Registration is a client found or registered for an MCP server. It is
// saved with the grant, so later refreshes use the same client.
type Registration struct {
	Resource     string `json:"resource"`
	Issuer       string `json:"issuer"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret,omitempty"`
	AuthStyle    string `json:"client_auth,omitempty"`
	AuthURL      string `json:"authorization_endpoint"`
	TokenURL     string `json:"token_endpoint"`
	RevokeURL    string `json:"revocation_endpoint,omitempty"`
}

// Apply points a client at this registration.
func (r *Registration) Apply(c *Client) {
	c.ClientID, c.ClientSecret, c.AuthStyle = r.ClientID, r.ClientSecret, r.AuthStyle
	c.Endpoints = Endpoints{AuthURL: r.AuthURL, TokenURL: r.TokenURL, RevokeURL: r.RevokeURL}
	c.Resource = r.Resource
}

// Discovery is what an MCP server and its authorization server publish.
type Discovery struct {
	Registration
	RegistrationURL string
	Scopes          []string // scopes_supported of the resource, if any
}

// Discover finds the authorization server of an MCP server (RFC 9728
// protected resource metadata, then RFC 8414 or OpenID metadata). The
// metadata must name the same resource and issuer it was fetched for, so
// a server cannot send the sign-in to someone else's endpoints.
func Discover(ctx context.Context, hc *http.Client, resource string) (*Discovery, error) {
	if !secureURL(resource) {
		return nil, fmt.Errorf("resource %q must be https", resource)
	}
	var prm struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
		ScopesSupported      []string `json:"scopes_supported"`
	}
	var tried []string
	found := false
	for _, u := range prmURLs(ctx, hc, resource) {
		tried = append(tried, u)
		if err := getJSON(ctx, hc, u, &prm); err == nil {
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("no protected resource metadata for %s (tried %s)", resource, strings.Join(tried, ", "))
	}
	if !sameResource(prm.Resource, resource) {
		return nil, fmt.Errorf("protected resource metadata is for %q, not %q", prm.Resource, resource)
	}
	if len(prm.AuthorizationServers) == 0 {
		return nil, errors.New("protected resource metadata names no authorization server")
	}
	issuer := prm.AuthorizationServers[0]
	if !secureURL(issuer) {
		return nil, fmt.Errorf("authorization server %q must be https", issuer)
	}
	var as struct {
		Issuer                string   `json:"issuer"`
		AuthorizationEndpoint string   `json:"authorization_endpoint"`
		TokenEndpoint         string   `json:"token_endpoint"`
		RevocationEndpoint    string   `json:"revocation_endpoint"`
		RegistrationEndpoint  string   `json:"registration_endpoint"`
		CodeChallengeMethods  []string `json:"code_challenge_methods_supported"`
	}
	found, tried = false, nil
	for _, u := range asURLs(issuer) {
		tried = append(tried, u)
		if err := getJSON(ctx, hc, u, &as); err == nil {
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("no authorization server metadata for %s (tried %s)", issuer, strings.Join(tried, ", "))
	}
	if as.Issuer != issuer {
		return nil, fmt.Errorf("authorization server metadata names issuer %q, not %q", as.Issuer, issuer)
	}
	for n, u := range map[string]string{"authorization_endpoint": as.AuthorizationEndpoint, "token_endpoint": as.TokenEndpoint} {
		if !secureURL(u) {
			return nil, fmt.Errorf("%s %q must be https", n, u)
		}
	}
	for n, u := range map[string]string{"revocation_endpoint": as.RevocationEndpoint, "registration_endpoint": as.RegistrationEndpoint} {
		if u != "" && !secureURL(u) {
			return nil, fmt.Errorf("%s %q must be https", n, u)
		}
	}
	if len(as.CodeChallengeMethods) > 0 && !contains(as.CodeChallengeMethods, "S256") {
		return nil, errors.New("the authorization server does not support PKCE with S256")
	}
	d := &Discovery{
		Registration: Registration{
			Resource: resource, Issuer: issuer,
			AuthURL: as.AuthorizationEndpoint, TokenURL: as.TokenEndpoint, RevokeURL: as.RevocationEndpoint,
		},
		RegistrationURL: as.RegistrationEndpoint,
		Scopes:          prm.ScopesSupported,
	}
	return d, nil
}

// Register registers KryptCode as a public client for one redirect URI
// (RFC 7591).
func Register(ctx context.Context, hc *http.Client, d *Discovery, redirectURI string) (*Registration, error) {
	if d.RegistrationURL == "" {
		return nil, errors.New("the authorization server does not offer client registration; set client_id in the config")
	}
	body, _ := json.Marshal(map[string]any{ // plain values; cannot fail
		"client_name":                "KryptCode",
		"redirect_uris":              []string{redirectURI},
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": "none",
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.RegistrationURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := (&Client{HTTP: hc}).do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("client registration failed: HTTP %d: %s", resp.StatusCode, clipText(b))
	}
	var out struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
		AuthMethod   string `json:"token_endpoint_auth_method"`
	}
	if err := json.Unmarshal(b, &out); err != nil || out.ClientID == "" {
		return nil, errors.New("client registration returned no client_id")
	}
	r := d.Registration
	r.ClientID, r.ClientSecret = out.ClientID, out.ClientSecret
	if out.AuthMethod == "client_secret_basic" {
		r.AuthStyle = "basic"
	}
	return &r, nil
}

// prmURLs lists where protected resource metadata may be: the URL a 401
// from the server points to, then the well-known locations (RFC 9728
// section 3.1, path first).
func prmURLs(ctx context.Context, hc *http.Client, resource string) []string {
	var out []string
	if u := metadataFromChallenge(ctx, hc, resource); u != "" {
		out = append(out, u)
	}
	ru, _ := url.Parse(resource) // checked by secureURL
	base := ru.Scheme + "://" + ru.Host + "/.well-known/oauth-protected-resource"
	if p := strings.TrimSuffix(ru.EscapedPath(), "/"); p != "" {
		out = append(out, base+p)
	}
	return append(out, base)
}

// metadataFromChallenge asks the server without a token and reads the
// resource_metadata parameter of its WWW-Authenticate reply.
func metadataFromChallenge(ctx context.Context, hc *http.Client, resource string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, resource, http.NoBody)
	if err != nil {
		return ""
	}
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := (&Client{HTTP: hc}).do(req)
	if err != nil {
		return ""
	}
	_ = resp.Body.Close() // only the headers matter
	if resp.StatusCode != http.StatusUnauthorized {
		return ""
	}
	for _, h := range resp.Header.Values("WWW-Authenticate") {
		if u := authParam(h, "resource_metadata"); secureURL(u) {
			return u
		}
	}
	return ""
}

// authParam reads one parameter of a WWW-Authenticate header (RFC 9110
// section 11.6.1): auth-params are token = token or quoted-string, names
// compared without regard to ASCII case. Scheme names and token68 values
// are skipped. Malformed input gives "", never a panic.
func authParam(h, name string) string {
	i := 0
	for i < len(h) {
		for i < len(h) && (h[i] == ' ' || h[i] == '\t' || h[i] == ',') {
			i++
		}
		start := i
		for i < len(h) && isTokenChar(h[i]) {
			i++
		}
		tok := h[start:i]
		if tok == "" {
			i++ // a stray character: skip it
			continue
		}
		j := i
		for j < len(h) && (h[j] == ' ' || h[j] == '\t') {
			j++
		}
		if j >= len(h) || h[j] != '=' {
			continue // a scheme name or token68
		}
		j++
		for j < len(h) && (h[j] == ' ' || h[j] == '\t') {
			j++
		}
		var val string
		if j < len(h) && h[j] == '"' {
			var b strings.Builder
			closed := false
			for j++; j < len(h); j++ {
				c := h[j]
				if c == '\\' && j+1 < len(h) {
					j++
					b.WriteByte(h[j])
					continue
				}
				if c == '"' {
					closed = true
					j++
					break
				}
				b.WriteByte(c)
			}
			if !closed {
				return ""
			}
			val = b.String()
		} else {
			k := j
			for j < len(h) && h[j] != ',' && h[j] != ' ' && h[j] != '\t' {
				j++
			}
			val = h[k:j]
		}
		i = j
		if strings.EqualFold(tok, name) {
			return val
		}
	}
	return ""
}

// isTokenChar reports whether c may appear in an RFC 9110 token.
func isTokenChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

// asURLs lists where an issuer's metadata may be (RFC 8414 section 3.1,
// then OpenID Connect discovery in both its forms).
func asURLs(issuer string) []string {
	u, _ := url.Parse(issuer) // checked by secureURL
	origin := u.Scheme + "://" + u.Host
	p := strings.TrimSuffix(u.EscapedPath(), "/")
	out := []string{origin + "/.well-known/oauth-authorization-server" + p, origin + "/.well-known/openid-configuration" + p}
	if p != "" {
		out = append(out, origin+p+"/.well-known/openid-configuration")
	}
	return out
}

func getJSON(ctx context.Context, hc *http.Client, u string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := (&Client{HTTP: hc}).do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// secureURL accepts https, and http only on loopback (local servers and
// tests).
func secureURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		h := u.Hostname()
		return h == "localhost" || h == "127.0.0.1" || h == "::1"
	}
	return false
}

// sameResource compares resource identifiers, ignoring a trailing slash.
func sameResource(a, b string) bool {
	return a != "" && strings.TrimSuffix(a, "/") == strings.TrimSuffix(b, "/")
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func clipText(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}
