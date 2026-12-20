// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package oauth

import (
	"net/http"

	"github.com/Saivineeth147/kryptcode/internal/config"
)

// FromConfig turns checked config entries into broker connections. hc is
// the HTTP client for token endpoints (nil: a default one).
func FromConfig(list []config.OAuthConn, hc *http.Client) []Connection {
	var out []Connection
	for _, c := range list {
		out = append(out, Connection{
			Name:        c.Name,
			Placeholder: c.Placeholder,
			Client: &Client{
				HTTP: hc, ClientID: c.ClientID, ClientSecret: c.ClientSecret, AuthStyle: c.AuthStyle,
				Endpoints: Endpoints{AuthURL: c.AuthURL, TokenURL: c.TokenURL, RevokeURL: c.RevokeURL},
			},
			Scopes:         c.Scopes,
			AgentScopes:    c.AgentScopes,
			ScopeOnRefresh: c.ScopeOnRefresh,
			TTL:            c.TTL,
			DPoP:           c.DPoP,
			ResourceHosts:  c.ResourceHosts,
			Agents:         c.AgentNames,
		})
	}
	return out
}
