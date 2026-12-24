// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"net/url"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/policy"
	"github.com/Saivineeth147/kryptcode/internal/secrets"
)

// OAuthFile is one entry under oauth: in the YAML.
type OAuthFile struct {
	Name            string            `yaml:"name"`
	Provider        string            `yaml:"provider"`
	Resource        string            `yaml:"resource"`
	ClientID        string            `yaml:"client_id"`
	ClientIDEnv     string            `yaml:"client_id_env"`
	ClientSecretEnv string            `yaml:"client_secret_env"`
	AuthURL         string            `yaml:"auth_url"`
	TokenURL        string            `yaml:"token_url"`
	RevokeURL       string            `yaml:"revoke_url"`
	AuthStyle       string            `yaml:"client_auth"`
	ScopeOnRefresh  *bool             `yaml:"scope_on_refresh"`
	Scopes          []string          `yaml:"scopes"`
	ResourceHosts   []string          `yaml:"resource_hosts"`
	TokenTTL        string            `yaml:"token_ttl"`
	DPoP            string            `yaml:"dpop"`
	Placeholder     string            `yaml:"placeholder"`
	ExportAs        []string          `yaml:"export_as"`
	AuthParams      map[string]string `yaml:"auth_params"`
	RedirectPort    int               `yaml:"redirect_port"`
	Agents          []struct {
		Name   string   `yaml:"name"`
		Scopes []string `yaml:"scopes"`
	} `yaml:"agents"`
}

// OAuthConn is a checked OAuth connection.
type OAuthConn struct {
	Name, Placeholder            string
	Provider, Resource           string // Resource: the MCP server URL, for provider mcp
	ClientID, ClientSecret       string
	AuthURL, TokenURL, RevokeURL string
	AuthStyle, DPoP              string
	Scopes                       []string
	AgentScopes                  map[string][]string
	AgentNames                   []string
	ScopeOnRefresh               bool
	TTL                          time.Duration
	ResourceHosts                []policy.HostPattern
	AuthParams                   map[string]string
	RedirectPort                 int
}

type preset struct {
	auth, token, revoke, style string
	scopeOnRefresh             bool
	resources                  []string
	params                     map[string]string
}

var presets = map[string]preset{
	"github": { //nolint:gosec // public OAuth endpoint URLs, not credentials
		auth: "https://github.com/login/oauth/authorize", token: "https://github.com/login/oauth/access_token",
		style: "post", scopeOnRefresh: false, resources: []string{"api.github.com", "uploads.github.com"},
	},
	"google": { //nolint:gosec // public OAuth endpoint URLs, not credentials
		auth: "https://accounts.google.com/o/oauth2/v2/auth", token: "https://oauth2.googleapis.com/token",
		revoke: "https://oauth2.googleapis.com/revoke", style: "post", scopeOnRefresh: true,
		resources: []string{"*.googleapis.com"}, params: map[string]string{"access_type": "offline", "prompt": "consent"},
	},
	"generic": {style: "basic", scopeOnRefresh: true},
	// MCP servers publish their authorization server; kryptcode login finds
	// it and registers a client, so no endpoints or client id are needed.
	"mcp": {style: "post"},
}

// endpointOK accepts https URLs, and http only for loopback addresses.
func endpointOK(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme == "http" {
		return localhost(u.Hostname())
	}
	return false
}

// localhost names this machine the way NO_PROXY of an agent does.
func localhost(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }

// needs reports whether the credentials of this connection have to be there.
func (c *Config) needs(conn string) bool {
	return !c.agentSide && (c.signIn == "" || c.signIn == conn)
}

func parseOAuth(list []OAuthFile, c *Config, secretList *[]secrets.Secret, bad func(string, ...any), getenv func(string) string, checkAgents func(string, []string)) {
	seen := map[string]bool{}
	for _, s := range *secretList {
		seen[s.Name] = true
	}
	for i, o := range list {
		where := fmt.Sprintf("oauth[%d]", i)
		if !nameRe.MatchString(o.Name) {
			bad("%s: name %q must be lower case letters, digits, - or _", where, o.Name)
			continue
		}
		where = fmt.Sprintf("oauth %q", o.Name)
		if seen[o.Name] {
			bad("%s: name already used by a secret or another connection", where)
		}
		seen[o.Name] = true
		prov := o.Provider
		if prov == "" {
			prov = "generic"
		}
		p, ok := presets[prov]
		if !ok {
			bad("%s: provider %q must be github, google, mcp or generic", where, o.Provider)
			continue
		}
		oc := OAuthConn{
			Name: o.Name, Placeholder: o.Placeholder, AuthURL: p.auth, TokenURL: p.token, RevokeURL: p.revoke,
			AuthStyle: p.style, ScopeOnRefresh: p.scopeOnRefresh, Scopes: o.Scopes, AgentScopes: map[string][]string{},
			AuthParams: map[string]string{}, RedirectPort: o.RedirectPort, DPoP: "auto",
			Provider: prov, Resource: o.Resource,
		}
		mcp := prov == "mcp"
		switch {
		case mcp && !endpointOK(o.Resource):
			bad("%s: resource must be the MCP server's https URL", where)
		case !mcp && o.Resource != "":
			bad("%s: resource is only for provider mcp", where)
		}
		if u, err := url.Parse(o.Resource); mcp && err == nil && localhost(u.Hostname()) {
			c.Warnings = append(c.Warnings, fmt.Sprintf("%s: agents talk to localhost directly, not through KryptCode, so they get no token for %s", where, o.Resource))
		}
		for k, v := range p.params {
			oc.AuthParams[k] = v
		}
		for k, v := range o.AuthParams {
			oc.AuthParams[k] = v
		}
		if oc.Placeholder == "" {
			oc.Placeholder = "kcp_oauth_" + o.Name
		}
		if !placeholderRe.MatchString(oc.Placeholder) {
			bad("%s: placeholder %q must be 5 to 128 letters, digits, _ . or -", where, oc.Placeholder)
		}
		if o.AuthURL != "" {
			oc.AuthURL = o.AuthURL
		}
		if o.TokenURL != "" {
			oc.TokenURL = o.TokenURL
		}
		if o.RevokeURL != "" {
			oc.RevokeURL = o.RevokeURL
		}
		for _, u := range []struct{ n, v string }{{"auth_url", oc.AuthURL}, {"token_url", oc.TokenURL}} {
			if u.v == "" {
				if !mcp {
					bad("%s: %s is required for provider %s", where, u.n, prov)
				}
			} else if !endpointOK(u.v) {
				bad("%s: %s %q must be https (http only for localhost)", where, u.n, u.v)
			}
		}
		if oc.RevokeURL != "" && !endpointOK(oc.RevokeURL) {
			bad("%s: revoke_url must be https", where)
		}
		if o.AuthStyle != "" {
			if o.AuthStyle != "post" && o.AuthStyle != "basic" {
				bad("%s: client_auth must be post or basic", where)
			}
			oc.AuthStyle = o.AuthStyle
		}
		if o.ScopeOnRefresh != nil {
			oc.ScopeOnRefresh = *o.ScopeOnRefresh
		}
		switch {
		case o.ClientID != "" && o.ClientIDEnv != "":
			bad("%s: use client_id or client_id_env, not both", where)
		case o.ClientID != "":
			oc.ClientID = o.ClientID
		case o.ClientIDEnv != "":
			oc.ClientID = getenv(o.ClientIDEnv)
			if oc.ClientID == "" && c.needs(o.Name) {
				bad("%s: environment variable %s is not set", where, o.ClientIDEnv)
			}
		case !mcp:
			bad("%s: client_id is required", where)
		}
		if o.ClientSecretEnv != "" {
			c.PrivateEnv = append(c.PrivateEnv, o.ClientSecretEnv)
			oc.ClientSecret = getenv(o.ClientSecretEnv)
			if oc.ClientSecret == "" && c.needs(o.Name) {
				bad("%s: environment variable %s is not set", where, o.ClientSecretEnv)
			}
		}
		switch o.DPoP {
		case "", "auto":
		case "off", "required":
			oc.DPoP = o.DPoP
		default:
			bad("%s: dpop must be off, auto or required", where)
		}
		oc.TTL = 15 * time.Minute
		if o.TokenTTL != "" {
			d, err := time.ParseDuration(o.TokenTTL)
			if err != nil || d < time.Minute || d > 24*time.Hour {
				bad("%s: token_ttl %q must be a duration between 1m and 24h", where, o.TokenTTL)
			} else {
				oc.TTL = d
			}
		}
		hosts := o.ResourceHosts
		if len(hosts) == 0 {
			hosts = p.resources
		}
		if len(hosts) == 0 && mcp {
			if u, err := url.Parse(o.Resource); err == nil && u.Host != "" {
				hosts = []string{u.Host}
			}
		}
		if len(hosts) == 0 {
			bad("%s: resource_hosts is required: where may its access tokens be sent?", where)
		}
		for _, h := range hosts {
			hp, err := policy.ParseHostPattern(h)
			if err != nil {
				bad("%s: %v", where, err)
				continue
			}
			switch hp.Reach() {
			case policy.Anyone:
				bad("%s: resource host '%s' would send tokens anywhere; name the hosts they are for", where, h)
				continue
			case policy.Shared:
				c.Warnings = append(c.Warnings, sharedHost(where, h, "token"))
			}
			oc.ResourceHosts = append(oc.ResourceHosts, hp)
		}
		allowed := map[string]bool{}
		for _, s := range o.Scopes {
			allowed[s] = true
		}
		for _, a := range o.Agents {
			checkAgents(where, []string{a.Name})
			oc.AgentNames = append(oc.AgentNames, a.Name)
			if len(a.Scopes) > 0 {
				for _, s := range a.Scopes {
					if !allowed[s] {
						bad("%s: agent %q scope %q is not in the connection's scopes", where, a.Name, s)
					}
				}
				oc.AgentScopes[a.Name] = a.Scopes
				if !oc.ScopeOnRefresh {
					c.Warnings = append(c.Warnings, fmt.Sprintf("%s: provider %s cannot narrow scopes on refresh, so agent %q gets the full token; narrow it with rules instead", where, prov, a.Name))
				}
			}
		}
		for _, e := range o.ExportAs {
			if !envNameRe.MatchString(e) {
				bad("%s: export_as %q is not a valid environment variable name", where, e)
			}
		}
		c.OAuth = append(c.OAuth, oc)
		*secretList = append(*secretList, secrets.Secret{
			Name: o.Name, Placeholder: oc.Placeholder, Hosts: oc.ResourceHosts, Agents: oc.AgentNames,
			In: map[secrets.Location]bool{secrets.InHeader: true}, Headers: map[string]bool{"Authorization": true},
			Dynamic: true, ExportAs: o.ExportAs,
		})
	}
}

func sharedHost(where, host, what string) string {
	return fmt.Sprintf("%s: anyone can get a server under '%s', and an agent could send the %s there; name your own hosts", where, host, what)
}
