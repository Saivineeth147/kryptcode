// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Saivineeth147/kryptcode/internal/ca"
	"github.com/Saivineeth147/kryptcode/internal/config"
)

func TestStarterConfigParses(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "agents"), 0o700)
	for _, a := range []string{"claude-code", "codex", "copilot", "grok", "muse", "opencode", "openclaw"} {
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
	envl, _ := childEnv(c, map[string]string{"GITHUB_TOKEN": "kcp_gh", "GH_TOKEN": "kcp_gh"}, "a", os.Environ(), os.Getenv)
	out := strings.Join(envl, "\n")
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
	envl, _ := childEnv(c, map[string]string{"KRYPTCODE_AGENT": "a"}, "a", os.Environ(), os.Getenv)
	out := strings.Join(envl, "\n")
	for _, leak := range []string{"tok-a-value", "tok-b-value", "client-secret-value"} {
		if strings.Contains(out, leak) {
			t.Fatalf("%s reached the agent environment:\n%s", leak, out)
		}
	}
}

// Windows takes GITHUB_TOKEN and github_token for one variable, and gives the
// agent only one of them: it must be the placeholder.
func TestChildEnvIgnoresCaseOnWindows(t *testing.T) {
	windows := runtime.GOOS == "windows"
	dir := t.TempDir()
	env := func(k string) string {
		if k == "SHORT_KEY" {
			return "" // so that its value is not known, only its name
		}
		return "model-real-value-1"
	}
	p := filepath.Join(dir, "kryptcode.yaml")
	os.WriteFile(p, []byte("agents:\n  - name: a\nsecrets:\n  - {name: m, from_env: MODEL_KEY, hosts: [m.com], export_as: [OPENAI_API_KEY]}\n  - {name: s, from_env: SHORT_KEY, hosts: [s.com]}\n"), 0o600)
	c, err := config.LoadAgentSide(p, env)
	if err != nil {
		t.Fatal(err)
	}
	environ := []string{"openai_api_key=some-other-real-key", "Short_Key=real-short-key", "no_Proxy=*", "Keep_Me=fine", `=C:=C:\work`}
	envl, drop := childEnv(c, map[string]string{"OPENAI_API_KEY": "kcp_m", "NO_PROXY": "localhost"}, "a", environ, env)
	out := strings.Join(envl, "\n")
	for _, name := range []string{"openai_api_key=", "Short_Key=", "no_Proxy="} {
		if strings.Contains(out, name) == windows {
			t.Errorf("%s: on Windows it must go, elsewhere it is another variable:\n%s", name, out)
		}
	}
	if !strings.Contains(out, "OPENAI_API_KEY=kcp_m") || !strings.Contains(out, "Keep_Me=fine") || !strings.Contains(out, `=C:=C:\work`) {
		t.Errorf("got:\n%s", out)
	}
	if windows != (len(drop) == 3) {
		t.Errorf("dropped %v", drop)
	}
	if reveals := revealer(c); (reveals("short_key=real-short-key") != "") != windows {
		t.Error("revealer does not compare names as the system does")
	}
}

// The agent side reads no secret values, but exec must still find copies
// of from_env and from_file secrets under other names, as kryptcode run
// would read them.
func TestChildEnvFindsCopiesOnAgentSide(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "openai.key")
	if err := os.WriteFile(keyFile, []byte("sk-real-openai-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgText := "agents:\n  - name: a\nsecrets:\n" +
		"  - name: github\n    from_env: GITHUB_TOKEN\n    hosts: [api.github.com]\n    export_as: [GITHUB_TOKEN]\n" +
		"  - name: openai\n    from_file: openai.key\n    hosts: [api.openai.com]\n    export_as: [OPENAI_API_KEY]\n"
	p := filepath.Join(dir, "kryptcode.yaml")
	if err := os.WriteFile(p, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}
	realEnv := map[string]string{"GITHUB_TOKEN": "ghp_real_github_value"}
	c, err := config.LoadAgentSide(p, func(k string) string { return realEnv[k] })
	if err != nil {
		t.Fatal(err)
	}
	environ := []string{
		"GITHUB_TOKEN=ghp_real_github_value",
		"GH_TOKEN=ghp_real_github_value",
		"GIT_ASKPASS_TOKEN=x-access-token:ghp_real_github_value@github.com", // a copy inside a longer value
		"OPENAI_KEY_BACKUP=sk-real-openai-value",
		"npm_config_https_proxy=http://elsewhere:3128",
		"GLOBAL_AGENT_HTTPS_PROXY=http://elsewhere:3128",
		"ALL_PROXY=socks5://elsewhere:1080",
		"SHORT=ghp_", // shorter than any secret: kept
		"KEEP_ME=fine",
	}
	set := map[string]string{"GITHUB_TOKEN": "kcp_github", "OPENAI_API_KEY": "kcp_openai", "ALL_PROXY": "http://a@127.0.0.1:8787"}
	envl, drop := childEnv(c, set, "a", environ, func(k string) string { return realEnv[k] })
	out := strings.Join(envl, "\n")
	for _, leak := range []string{"ghp_real_github_value", "sk-real-openai-value", "elsewhere"} {
		if strings.Contains(out, leak) {
			t.Fatalf("%s reached the agent environment:\n%s", leak, out)
		}
	}
	for _, want := range []string{"GITHUB_TOKEN=kcp_github", "OPENAI_API_KEY=kcp_openai", "KEEP_ME=fine", "SHORT=ghp_", "ALL_PROXY=http://a@127.0.0.1:8787"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %s:\n%s", want, out)
		}
	}
	var names []string
	for _, d := range drop {
		names = append(names, d.name)
		if strings.Contains(d.why, "real_") || strings.Contains(d.why, "sk-") {
			t.Fatalf("warning shows a value: %q", d.why)
		}
	}
	if got := strings.Join(names, ","); got != "GH_TOKEN,GIT_ASKPASS_TOKEN,GLOBAL_AGENT_HTTPS_PROXY,OPENAI_KEY_BACKUP,npm_config_https_proxy" {
		t.Fatalf("dropped %s", got)
	}
	// An unreadable key file is skipped, not fatal.
	if err := os.Remove(keyFile); err != nil {
		t.Fatal(err)
	}
	if _, drop := childEnv(c, set, "a", environ, func(k string) string { return realEnv[k] }); len(drop) != 4 {
		t.Fatalf("without the key file: %+v", drop)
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

// The agent may change folder, so a config named by a relative path must not
// lead to relative names in its environment.
func TestAgentEnvIsAbsolute(t *testing.T) {
	path, _ := doctorSetup(t)
	t.Chdir(filepath.Dir(path))
	c, err := config.LoadAgentSide(filepath.Base(path), func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	env, err := agentEnv(c, "a")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "KRYPTCODE_CONFIG", "GIT_SSL_CAINFO"} {
		if !filepath.IsAbs(env[k]) {
			t.Errorf("%s=%s", k, env[k])
		}
	}
}

// Service managers start programs with the null device as standard input.
func TestNullIsNoTerminal(t *testing.T) {
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if isTerminal(f) {
		t.Error("the null device counts as a terminal")
	}
}

func TestInitRepairsTheCA(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kc", "kryptcode.yaml")
	for range 2 {
		if code := runMain("init", []string{"--config", path}); code != 0 {
			t.Fatalf("init exit %d", code)
		}
	}
	before, err := ca.Load(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(ca.CertPath(filepath.Dir(path))); err != nil {
		t.Fatal(err)
	}
	if code := runMain("init", []string{"--config", path}); code != 0 {
		t.Fatalf("init without ca.pem: exit %d", code)
	}
	after, err := ca.Load(filepath.Dir(path))
	if err != nil || after.Fingerprint() == before.Fingerprint() {
		t.Fatalf("no new CA: %v", err)
	}
	bundle, err := os.ReadFile(filepath.Join(filepath.Dir(path), "ca-bundle.pem"))
	if err != nil || !strings.Contains(string(bundle), string(after.CertPEM)) {
		t.Fatalf("the bundle lacks the new CA: %v", err)
	}
}

func TestConfigFlag(t *testing.T) {
	t.Setenv("KRYPTCODE_CONFIG", "")
	dir := t.TempDir()
	if got := configFlag(homeConfigPath()); got != "" {
		t.Errorf("default place: %q", got)
	}
	if got := configFlag(filepath.Join(dir, "a b", "k.yaml")); got != ` --config "`+filepath.Join(dir, "a b", "k.yaml")+`"` {
		t.Errorf("with a space: %q", got)
	}
}
