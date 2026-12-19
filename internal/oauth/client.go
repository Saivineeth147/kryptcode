// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package oauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Endpoints of an authorization server.
type Endpoints struct {
	AuthURL   string
	TokenURL  string
	RevokeURL string
}

// Client talks to a token endpoint.
type Client struct {
	HTTP         *http.Client
	ClientID     string
	ClientSecret string
	AuthStyle    string // "post" (client_id and secret in the body) or "basic"
	Endpoints    Endpoints
	Resource     string // RFC 8707 resource indicator, sent with every token request
	DPoP         *Key   // nil: no DPoP
	Now          func() time.Time
}

// TokenResponse is a parsed token endpoint reply.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope"`
}

// Error is an OAuth error reply.
type Error struct {
	Status      int
	Code        string
	Description string
}

func (e *Error) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("oauth error %s (HTTP %d): %s", e.Code, e.Status, e.Description)
	}
	return fmt.Sprintf("oauth error %s (HTTP %d)", e.Code, e.Status)
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Exchange trades an authorization code (with its PKCE verifier) for tokens.
func (c *Client) Exchange(ctx context.Context, code, verifier, redirectURI string) (*TokenResponse, error) {
	f := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier}, "redirect_uri": {redirectURI}}
	return c.token(ctx, f)
}

// Refresh uses a refresh token. scopes, if given, asks for a narrower set.
func (c *Client) Refresh(ctx context.Context, refreshToken string, scopes []string) (*TokenResponse, error) {
	f := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}
	if len(scopes) > 0 {
		f.Set("scope", strings.Join(scopes, " "))
	}
	return c.token(ctx, f)
}

func (c *Client) token(ctx context.Context, form url.Values) (*TokenResponse, error) {
	if c.Resource != "" {
		form.Set("resource", c.Resource)
	}
	resp, err := c.post(ctx, form, "")
	if err != nil {
		return nil, err
	}
	// One retry when the server asks for a DPoP nonce (RFC 9449 section 8).
	if resp.err != nil {
		if resp.err.Code == "use_dpop_nonce" && c.DPoP != nil && resp.nonce != "" {
			resp, err = c.post(ctx, form, resp.nonce)
			if err != nil {
				return nil, err
			}
		}
		if resp.err != nil {
			return nil, resp.err
		}
	}
	return resp.tok, nil
}

type postResult struct {
	tok   *TokenResponse
	err   *Error
	nonce string
}

func (c *Client) post(ctx context.Context, form url.Values, nonce string) (*postResult, error) {
	req, err := c.formRequest(ctx, c.Endpoints.TokenURL, form)
	if err != nil {
		return nil, err
	}
	if c.DPoP != nil {
		if nonce == "" {
			nonce = c.DPoP.Nonce(c.Endpoints.TokenURL)
		}
		p, err := c.DPoP.Proof("POST", c.Endpoints.TokenURL, "", nonce, c.now())
		if err != nil {
			return nil, err
		}
		req.Header.Set("DPoP", p)
	}
	resp, err := c.do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	out := &postResult{nonce: resp.Header.Get("DPoP-Nonce")}
	if c.DPoP != nil && out.nonce != "" {
		c.DPoP.SetNonce(c.Endpoints.TokenURL, out.nonce)
	}
	var raw struct {
		TokenResponse
		ExpiresIn   json.Number `json:"expires_in"`
		Error       string      `json:"error"`
		Description string      `json:"error_description"`
	}
	ct := resp.Header.Get("Content-Type")
	if strings.Contains(ct, "application/x-www-form-urlencoded") || strings.Contains(ct, "text/plain") {
		v, _ := url.ParseQuery(string(body))
		raw.AccessToken, raw.TokenType, raw.RefreshToken, raw.Scope = v.Get("access_token"), v.Get("token_type"), v.Get("refresh_token"), v.Get("scope")
		raw.ExpiresIn = json.Number(v.Get("expires_in"))
		raw.Error, raw.Description = v.Get("error"), v.Get("error_description")
	} else if err := json.Unmarshal(body, &raw); err != nil {
		return nil, &Error{Status: resp.StatusCode, Code: "bad_response", Description: "token endpoint did not return JSON"}
	}
	if raw.Error != "" || resp.StatusCode >= 400 {
		code := raw.Error
		if code == "" {
			code = "http_error"
		}
		out.err = &Error{Status: resp.StatusCode, Code: code, Description: raw.Description}
		return out, nil
	}
	if raw.AccessToken == "" {
		out.err = &Error{Status: resp.StatusCode, Code: "bad_response", Description: "no access_token"}
		return out, nil
	}
	t := raw.TokenResponse
	if raw.ExpiresIn != "" {
		n, _ := raw.ExpiresIn.Int64()
		t.ExpiresIn = n
	}
	out.tok = &t
	return out, nil
}

// formRequest builds a POST with client authentication in the configured
// style (RFC 6749 section 2.3.1).
func (c *Client) formRequest(ctx context.Context, endpoint string, form url.Values) (*http.Request, error) {
	f := url.Values{}
	for k, v := range form {
		f[k] = v
	}
	if c.AuthStyle != "basic" || c.ClientSecret == "" {
		f.Set("client_id", c.ClientID)
		if c.ClientSecret != "" {
			f.Set("client_secret", c.ClientSecret)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(f.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if c.AuthStyle == "basic" && c.ClientSecret != "" {
		req.SetBasicAuth(url.QueryEscape(c.ClientID), url.QueryEscape(c.ClientSecret))
	}
	return req, nil
}

// do sends a request that carries a credential. Redirects are not
// followed, so a credential never goes to a second address.
func (c *Client) do(req *http.Request) (*http.Response, error) {
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	cp := *hc
	cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return cp.Do(req)
}

// ErrNoRevocation means the connection has no revocation endpoint.
var ErrNoRevocation = errors.New("no revoke_url configured")

// Revoke asks the provider to revoke a refresh token (RFC 7009).
func (c *Client) Revoke(ctx context.Context, refreshToken string) error {
	if c.Endpoints.RevokeURL == "" {
		return ErrNoRevocation
	}
	req, err := c.formRequest(ctx, c.Endpoints.RevokeURL, url.Values{"token": {refreshToken}, "token_type_hint": {"refresh_token"}})
	if err != nil {
		return err
	}
	resp, err := c.do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("revocation endpoint answered HTTP %d", resp.StatusCode)
	}
	return nil
}
