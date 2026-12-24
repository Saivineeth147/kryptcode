// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf16"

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
		"host '*:443' would let the secret go to any site": `
secrets:
  - name: github
    from_env: GH
    hosts: ["*:443"]`,
		"host '*.co.uk' would let the secret go to any site": `
secrets:
  - name: github
    from_env: GH
    hosts: ["*.co.uk"]`,
		"resource host '*.com' would send tokens anywhere": `
oauth:
  - name: g
    provider: google
    client_id: x
    resource_hosts: ["*.com"]`,
		"resource host ' * ' would send tokens anywhere": `
oauth:
  - name: g
    provider: google
    client_id: x
    resource_hosts: [" * "]`,
		"resource host '*:443' would send tokens anywhere": `
oauth:
  - name: g
    provider: google
    client_id: x
    resource_hosts: ["*:443"]`,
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

// Key files as Windows tools write them: with a byte order mark, as UTF-16,
// with Windows line ends.
func TestKeyFileEncodings(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tok")
	y := "secrets:\n  - name: f\n    from_file: tok\n    hosts: [a.com]\n"
	const key = "file-secret-valué"
	wide := func(order binary.AppendByteOrder, s string) string {
		var b []byte
		for _, u := range utf16.Encode([]rune(s)) {
			b = order.AppendUint16(b, u)
		}
		return string(b)
	}
	for name, text := range map[string]string{
		"plain": key, "line end": key + "\r\n", "UTF-8 mark": "\ufeff" + key + "\r\n",
		"UTF-16 LE": wide(binary.LittleEndian, "\ufeff"+key+"\r\n"), "UTF-16 BE": wide(binary.BigEndian, "\ufeff"+key),
	} {
		os.WriteFile(p, []byte(text), 0o600)
		c, err := Parse([]byte(y), dir, goodEnv)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		r := c.Secrets.Outbound("x", "a.com", 443, "/", secrets.InHeader, "Authorization")
		if got := r.ReplaceString("kcp_f", nil); got != key {
			t.Errorf("%s: got %q", name, got)
		}
		cfg := filepath.Join(dir, "kryptcode.yaml")
		os.WriteFile(cfg, []byte(y), 0o600)
		if c, err = LoadAgentSide(cfg, goodEnv); err != nil {
			t.Fatal(err)
		}
		if vals := c.PrivateValues(goodEnv, ""); len(vals) != 1 || vals[0].Value != key {
			t.Errorf("%s: copies of the key are not found: %q", name, vals)
		}
	}
	for _, text := range []string{"\ufeff", "\xff\xfe", "\xff\xfe\r\x00\n\x00", "\r\n"} {
		os.WriteFile(p, []byte(text), 0o600)
		if _, err := Parse([]byte(y), dir, goodEnv); err == nil || !strings.Contains(err.Error(), "is empty") {
			t.Errorf("%q: got %v", text, err)
		}
	}
	// An odd number of bytes is not UTF-16. Whatever it is, it does not get lost.
	os.WriteFile(p, []byte("\xff\xfekey-value"), 0o600)
	if _, err := Parse([]byte(y), dir, goodEnv); err != nil {
		t.Error(err)
	}
}

func TestHomeInPaths(t *testing.T) {
	home := t.TempDir()
	env := func(k string) string { return map[string]string{"HOME": home}[k] }
	want := filepath.Join(home, "a", "b")
	if got := expand("~/a/b", "/base", env); got != want {
		t.Errorf("got %s", got)
	}
	if got := expand(`~\a\b`, home, env); (got == want) != (runtime.GOOS == "windows") {
		t.Errorf("got %s", got)
	}
}

// login and logout need the credentials of their own connection and no other.
func TestSignInNeedsOnlyItsOwn(t *testing.T) {
	y := []byte(`
require_agent_auth: true
agents:
  - {name: a, token_env: MISSING_A}
  - {name: b, token_file: missing-b.token}
secrets:
  - {name: s1, from_env: MISSING_S, hosts: [a.com]}
  - {name: s2, from_file: missing-s, hosts: [a.com]}
oauth:
  - {name: one, provider: google, client_id: x, client_secret_env: ONE}
  - {name: two, provider: google, client_id: x, client_secret_env: TWO}
`)
	get := env(map[string]string{"ONE": "client-secret-one"})
	c, err := parse(y, t.TempDir(), Options{Getenv: get, SkipStores: true, SignIn: "one"})
	if err != nil {
		t.Fatal(err)
	}
	if c.OAuth[0].ClientSecret != "client-secret-one" {
		t.Fatalf("%+v", c.OAuth[0])
	}
	if _, err := parse(y, t.TempDir(), Options{Getenv: get, SkipStores: true, SignIn: "two"}); err == nil || !strings.Contains(err.Error(), "TWO is not set") {
		t.Fatalf("its own secret: %v", err)
	}
	if _, err := parse(y, t.TempDir(), Options{Getenv: get}); err == nil {
		t.Fatal("run accepted a config without its keys")
	}
}

// Agents reach localhost past the gateway, so rules for it would only look as
// if they worked.
func TestLocalhostWarnings(t *testing.T) {
	c, err := Parse([]byte(`
rules:
  - {hosts: ["*"], action: allow}
mcp:
  - {name: local, url: "http://localhost:3000/mcp", tools: [{match: [x], action: allow}]}
  - {name: far, url: "https://mcp.example/mcp", tools: [{match: [x], action: allow}]}
oauth:
  - {name: near, provider: mcp, resource: "http://127.0.0.1:3000/mcp"}
`), t.TempDir(), goodEnv)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(c.Warnings, "\n")
	for _, want := range []string{`mcp "local": agents talk to localhost directly`, `oauth "near": agents talk to localhost directly`} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}
	if strings.Contains(all, `"far": agents talk`) {
		t.Errorf("a warning too many:\n%s", all)
	}
}

func TestSharedHostWarning(t *testing.T) {
	c, err := Parse([]byte(`
secrets:
  - {name: a, from_env: GH, hosts: ["*.vercel.app", "*.example.com", "*.internal", my.vercel.app]}
oauth:
  - {name: g, provider: google, client_id: x, resource_hosts: ["*.amazonaws.com", "*.googleapis.com"]}
`), t.TempDir(), goodEnv)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Warnings) != 3 || !strings.Contains(c.Warnings[0], "under '*.vercel.app'") || !strings.Contains(c.Warnings[1], "under '*.amazonaws.com'") {
		t.Errorf("got %q", c.Warnings)
	}
}
