// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Saivineeth147/kryptcode/internal/secrets"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

var goodEnv = env(map[string]string{"GH": "ghp_1234567890", "TOK": "t0ken-value", "HOME": "/home/x"})

func TestValidConfigDefaults(t *testing.T) {
	home := t.TempDir()
	c, err := Parse([]byte(`
secrets:
  - name: github
    from_env: GH
    hosts: [api.github.com]
rules:
  - hosts: [api.github.com]
    action: allow
`), "/etc/tg", env(map[string]string{"GH": "ghp_1234567890", "HOME": home}))
	if err != nil {
		t.Fatal(err)
	}
	kc := filepath.Join(home, ".kryptcode")
	if c.Listen != "127.0.0.1:8787" || c.Home != kc || c.AuditLog != filepath.Join(kc, "audit.jsonl") || c.DenyUnbound || c.MaxBufferedBody != 16<<20 {
		t.Fatalf("defaults: %+v", c)
	}
	if c.Policy.Default.String() != "deny" || c.Secrets.Len() != 1 || c.Policy.Rules[0].Name != "rule-1" {
		t.Fatalf("policy %+v", c.Policy)
	}
}

func TestConfigErrors(t *testing.T) {
	cases := map[string]string{
		"field listne not found": `
listne: 127.0.0.1:1`,
		"not a loopback address": `
listen: 0.0.0.0:8787`,
		"is not set": `
secrets:
  - name: github
    from_env: MISSING
    hosts: [api.github.com]`,
		"exactly one of": `
secrets:
  - name: github
    from_env: GH
    value: abcdefghijk
    hosts: [api.github.com]`,
		"shorter than": `
secrets:
  - name: github
    value: short
    hosts: [api.github.com]`,
		"hosts is empty": `
secrets:
  - name: github
    from_env: GH`,
		"any site": `
secrets:
  - name: github
    from_env: GH
    hosts: ["*"]`,
		"listed twice": `
secrets:
  - name: github
    from_env: GH
    hosts: [a.com]
  - name: github
    from_env: GH
    hosts: [a.com]`,
		"same placeholder": `
secrets:
  - name: a
    from_env: GH
    placeholder: kcp_same
    hosts: [a.com]
  - name: b
    value: another-secret-value
    placeholder: kcp_same
    hosts: [b.com]`,
		"contains the placeholder": `
secrets:
  - name: gh
    from_env: GH
    hosts: [a.com]
  - name: gh2
    value: another-secret-value
    placeholder: kcp_gh_two
    hosts: [b.com]`,
		"action is missing": `
rules:
  - hosts: [a.com]`,
		"unknown action": `
rules:
  - hosts: [a.com]
    action: permit`,
		"must start with /": `
rules:
  - hosts: [a.com]
    paths: ["v1/**"]
    action: allow`,
		"only allowed as": `
rules:
  - hosts: ["api.*.com"]
    action: allow`,
		"unknown agent": `
agents:
  - name: claude-code
rules:
  - hosts: [a.com]
    agents: [codex]
    action: allow`,
		"needs token_env": `
require_agent_auth: true
agents:
  - name: claude-code`,
		"bad method": `
rules:
  - hosts: [a.com]
    methods: ["GE T"]
    action: allow`,
		"punycode": `
rules:
  - hosts: ["exämple.com"]
    action: allow`,
		"upstream_proxy": `
upstream_proxy: "socks5://x:1"`,
		"config is empty": ``,
		"both export GITHUB_TOKEN": `
secrets:
  - name: a
    from_env: GH
    hosts: [api.github.com]
    export_as: [GITHUB_TOKEN]
  - name: b
    from_env: TOK
    hosts: [example.com]
    export_as: [GITHUB_TOKEN]`,
		"secret \"github\": path \"repos/x\" must start with /": `
secrets:
  - name: github
    from_env: GH
    hosts: [api.github.com]
    paths: [repos/x]`,
		"paths is empty; name the GraphQL endpoint": `
graphql:
  - name: gh
    hosts: [api.github.com]`,
		"graphql \"gh\": hosts is empty": `
graphql:
  - name: gh
    paths: [/graphql]`,
		"is not a field name or *": `
graphql:
  - name: gh
    hosts: [api.github.com]
    paths: [/graphql]
    mutations: [add-comment]`,
		"deny_mutations: \"a b\" is not a field name": `
graphql:
  - name: gh
    hosts: [api.github.com]
    paths: [/graphql]
    deny_mutations: [a b]`,
		"graphql \"gh\": name used twice": `
graphql:
  - name: gh
    hosts: [api.github.com]
    paths: [/graphql]
  - name: gh
    hosts: [api.github.com]
    paths: [/graphql]`,
		"no agents are listed": `
require_agent_auth: true
rules:
  - hosts: [example.com]
    action: allow`,
	}
	for want, y := range cases {
		_, err := Parse([]byte(y), "/tmp", goodEnv)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v", want, err)
		}
	}
}

func TestSeveralErrorsReportedTogether(t *testing.T) {
	_, err := Parse([]byte(`
rules:
  - hosts: [a.com]
  - hosts: [b.com]
    action: nope
`), "/tmp", goodEnv)
	if err == nil || !strings.Contains(err.Error(), "action is missing") || !strings.Contains(err.Error(), "unknown action") {
		t.Fatalf("got %v", err)
	}
}

func TestSecretFilePermissions(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tok")
	os.WriteFile(p, []byte("file-secret-value\n"), 0o644)
	y := "secrets:\n  - name: f\n    from_file: tok\n    hosts: [a.com]\n"
	if runtime.GOOS != "windows" {
		if _, err := Parse([]byte(y), dir, goodEnv); err == nil || !strings.Contains(err.Error(), "readable by other users") {
			t.Fatalf("got %v", err)
		}
	}
	os.Chmod(p, 0o600)
	c, err := Parse([]byte(y), dir, goodEnv)
	if err != nil {
		t.Fatal(err)
	}
	// Trailing newline is dropped.
	r := c.Secrets.Outbound("x", "a.com", 443, "/", secrets.InHeader, "Authorization")
	if got := r.ReplaceString("kcp_f", nil); got != "file-secret-value" {
		t.Fatalf("got %q", got)
	}
}
