// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Saivineeth147/kryptcode/internal/config"
)

func TestStarterConfigParses(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "agents"), 0o700)
	for _, a := range []string{"claude-code", "codex", "opencode", "openclaw"} {
		os.WriteFile(filepath.Join(dir, "agents", a+".token"), []byte("tok-"+a+"\n"), 0o600)
	}
	p := filepath.Join(dir, "kryptcode.yaml")
	os.WriteFile(p, exampleConfig, 0o600)
	env := map[string]string{"GITHUB_TOKEN": "ghp_example_value_123", "HOME": dir}
	c, err := config.Load(p, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	if c.Agents["codex"].Token != "tok-codex" || c.Secrets.Len() != 1 {
		t.Fatalf("%+v", c.Agents)
	}
	examples, _ := os.ReadFile("../../examples/kryptcode.yaml")
	if !bytes.Equal(examples, exampleConfig) {
		t.Fatal("examples/kryptcode.yaml and cmd/kryptcode/example.yaml differ")
	}
}

func TestChildEnvDropsRealSecrets(t *testing.T) {
	dir := t.TempDir()
	cfgText := "agents:\n  - name: a\nsecrets:\n  - name: gh\n    from_env: GITHUB_TOKEN\n    hosts: [api.github.com]\n    export_as: [GITHUB_TOKEN, GH_TOKEN]\n"
	env := map[string]string{"GITHUB_TOKEN": "ghp_real_value_123"}
	c, err := config.Parse([]byte(cfgText), dir, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GITHUB_TOKEN", "ghp_real_value_123")
	t.Setenv("SOME_COPY", "ghp_real_value_123") // same value under another name
	t.Setenv("KEEP_ME", "fine")
	out := strings.Join(childEnv(c, map[string]string{"GITHUB_TOKEN": "kcp_gh", "GH_TOKEN": "kcp_gh"}), "\n")
	if strings.Contains(out, "ghp_real_value_123") {
		t.Fatalf("real secret reached the agent environment:\n%s", out)
	}
	if !strings.Contains(out, "GITHUB_TOKEN=kcp_gh") || !strings.Contains(out, "KEEP_ME=fine") {
		t.Fatalf("env wrong:\n%s", out)
	}
}

func TestChildEnvDropsTokensAndClientSecrets(t *testing.T) {
	cfgText := "require_agent_auth: true\nagents:\n  - name: a\n    token_env: A_TOK\n  - name: b\n    token_env: B_TOK\n" +
		"oauth:\n  - name: acme\n    provider: generic\n    client_id: cid\n    client_secret_env: ACME_SECRET\n" +
		"    auth_url: https://auth.example.com/a\n    token_url: https://auth.example.com/t\n    resource_hosts: [api.example.com]\n"
	env := map[string]string{"A_TOK": "tok-a-value", "B_TOK": "tok-b-value"}
	p := filepath.Join(t.TempDir(), "kryptcode.yaml")
	os.WriteFile(p, []byte(cfgText), 0o600)
	c, err := config.LoadAgentSide(p, func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"A_TOK": "tok-a-value", "B_TOK": "tok-b-value", "ACME_SECRET": "client-secret-value"} {
		t.Setenv(k, v)
	}
	out := strings.Join(childEnv(c, map[string]string{"KRYPTCODE_AGENT": "a"}), "\n")
	for _, leak := range []string{"tok-a-value", "tok-b-value", "client-secret-value"} {
		if strings.Contains(out, leak) {
			t.Fatalf("%s reached the agent environment:\n%s", leak, out)
		}
	}
}

func TestDialAddr(t *testing.T) {
	for in, want := range map[string]string{
		"127.0.0.1:8787": "127.0.0.1:8787", ":8787": "127.0.0.1:8787", "0.0.0.0:8787": "127.0.0.1:8787",
		"[::]:8787": "[::1]:8787", "[::1]:8787": "[::1]:8787", "192.168.1.5:9000": "192.168.1.5:9000",
	} {
		if got := dialAddr(in); got != want {
			t.Errorf("dialAddr(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCheckJSON(t *testing.T) {
	dir := t.TempDir()
	cfg := "rules:\n  - name: gh\n    hosts: [api.github.com]\n    methods: [GET]\n    action: allow\n"
	c, err := config.Parse([]byte(cfg), dir, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(buildCheck("x.yaml", c))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"default":"deny"`, `"action":"allow","name":"gh","hosts":["api.github.com"],"methods":["GET"]`, `require_agent_auth is off`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("missing %s in %s", want, b)
		}
	}
}

func TestDetect(t *testing.T) {
	onPath := map[string]bool{"codex": true, "openclaw": true}
	look := func(b string) (string, error) {
		if onPath[b] {
			return "/usr/bin/" + b, nil
		}
		return "", os.ErrNotExist
	}
	found, keys := detect(look, func(k string) string {
		if k == "OPENAI_API_KEY" {
			return "sk-x"
		}
		return ""
	})
	if strings.Join(found, ",") != "codex,openclaw" || len(keys) != 1 || keys[0].secret != "openai" {
		t.Fatalf("found %v keys %v", found, keys)
	}
	for b, a := range agentBinaries {
		if !bytes.Contains(exampleConfig, []byte("name: "+a+"\n")) {
			t.Errorf("starter config has no agent %q for %q", a, b)
		}
	}
}

func TestCompletionCoversEveryCommand(t *testing.T) {
	for _, c := range commands {
		if _, ok := commandFlags[c.name]; !ok {
			t.Errorf("no completion flags for command %q", c.name)
		}
	}
	if code := runMain("completion", []string{"tcsh"}); code != 1 {
		t.Fatalf("unknown shell exit %d", code)
	}
}
