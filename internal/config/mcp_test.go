// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"
)

func TestOAuthProviderMCP(t *testing.T) {
	env := func(string) string { return "" }
	c, err := Parse([]byte("oauth:\n  - name: notion\n    provider: mcp\n    resource: https://mcp.notion.com/mcp\n"), t.TempDir(), env)
	if err != nil {
		t.Fatal(err)
	}
	o := c.OAuth[0]
	if o.Provider != "mcp" || o.Resource != "https://mcp.notion.com/mcp" || o.ClientID != "" || len(o.ResourceHosts) != 1 || o.ResourceHosts[0].Raw != "mcp.notion.com" {
		t.Errorf("conn %+v", o)
	}
	for yaml, want := range map[string]string{
		"oauth:\n  - name: n\n    provider: mcp\n":                                                                                                    "resource must be",
		"oauth:\n  - name: n\n    provider: mcp\n    resource: http://mcp.example.test/mcp\n":                                                         "resource must be",
		"oauth:\n  - name: n\n    provider: github\n    client_id: x\n    resource: https://a.test/mcp\n":                                             "only for provider mcp",
		"oauth:\n  - name: n\n    provider: generic\n    token_url: https://a.test/t\n    auth_url: https://a.test/a\n    resource_hosts: [a.test]\n": "client_id is required",
	} {
		if _, err := Parse([]byte(yaml), t.TempDir(), env); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: err = %v, want %q", yaml, err, want)
		}
	}
}
