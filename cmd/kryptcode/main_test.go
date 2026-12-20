// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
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
