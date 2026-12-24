// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Saivineeth147/kryptcode/internal/keystore/keystoretest"
	"github.com/Saivineeth147/kryptcode/internal/secrets"
)

// fakeStores answers with values by name and records what was read.
type fakeStores struct {
	values map[string]string
	read   []string

	notReady error
	looked   int // for op
}

func (f *fakeStores) get(id string) ([]byte, error) {
	f.read = append(f.read, id)
	if v, ok := f.values[id]; ok {
		return []byte(v), nil
	}
	return nil, errors.New("no such item")
}

func (f *fakeStores) Keychain(s, a string) ([]byte, error)   { return f.get(s + "|" + a) }
func (f *fakeStores) OnePassword(ref string) ([]byte, error) { return f.get(ref) }
func (f *fakeStores) KeychainReady() error                   { return f.notReady }
func (f *fakeStores) OnePasswordReady() error                { f.looked++; return f.notReady }

const storesConfig = `
secrets:
  - name: github
    from_keychain: {service: kryptcode, account: github}
    hosts: [api.github.com]
  - name: openai
    from_1password: op://Private/OpenAI/credential
    hosts: [api.openai.com]
  - name: plain
    from_env: GH
    hosts: [example.com]
`

func TestKeyStoresAreRead(t *testing.T) {
	f := &fakeStores{values: map[string]string{"kryptcode|github": "ghp_fromkeychain", "op://Private/OpenAI/credential": "sk-from-1password"}}
	var told []string
	c, err := parse([]byte(storesConfig), t.TempDir(), Options{Getenv: goodEnv, stores: f, allow1Password: true, Reading: func(s, w string) { told = append(told, s+" from "+w) }})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(told, ", "); got != "github from the keychain, openai from 1Password" {
		t.Errorf("announced %q", got)
	}
	// The values are swapped in, and scrubbed like any other secret.
	for host, want := range map[string]string{"api.github.com": "ghp_fromkeychain", "api.openai.com": "sk-from-1password"} {
		rep := c.Secrets.Outbound("unknown", host, 443, "/", secrets.InHeader, "Authorization")
		if got := rep.ReplaceString("kcp_github kcp_openai", nil); !strings.Contains(got, want) {
			t.Errorf("%s gets %q", host, got)
		}
		if got := c.Secrets.RedactString("x " + want); strings.Contains(got, want) {
			t.Errorf("not scrubbed: %q", got)
		}
	}
	if len(c.Warnings) != 1 { // only require_agent_auth
		t.Errorf("warnings: %q", c.Warnings)
	}
}

func TestKeyStoresAreNotReadWithoutNeed(t *testing.T) {
	for name, o := range map[string]Options{"agent side": {AgentSide: true}, "sign-in": {SkipStores: true}} {
		f := &fakeStores{}
		o.Getenv, o.stores, o.allow1Password = goodEnv, f, true
		_, err := parse([]byte(storesConfig), t.TempDir(), o)
		if err != nil || len(f.read) != 0 {
			t.Fatalf("%s: read %q, %v", name, f.read, err)
		}
	}
	// A mistake elsewhere is reported before anyone is asked for anything.
	f := &fakeStores{}
	_, err := parse([]byte(storesConfig+"rules:\n  - hosts: [a.com]\n    action: maybe\n"), t.TempDir(), Options{Getenv: goodEnv, stores: f, allow1Password: true})
	if err == nil || len(f.read) != 0 {
		t.Fatalf("read %q, %v", f.read, err)
	}
}

func TestKeyStoreValuesAreChecked(t *testing.T) {
	long := strings.Repeat("k", 128)
	for name, c := range map[string]struct{ value, err, warning string }{
		"missing":              {"", `secret "github": no such item`, ""},
		"short":                {"short", "shorter than 8", ""},
		"own placeholder":      {"xx-kcp_github-xx", "its own placeholder", ""},
		"another placeholder":  {"xx-kcp_openai-xx", `the placeholder of "openai"`, ""},
		"cut at 128":           {long, "", "exactly 128 characters"},
		"129 is fine":          {long + "k", "", ""},
		"every error is shown": {"short", `secret "openai": no such item`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeStores{values: map[string]string{"op://Private/OpenAI/credential": "sk-from-1password"}}
			if c.value != "" {
				f.values["kryptcode|github"] = c.value
			}
			if name == "every error is shown" {
				delete(f.values, "op://Private/OpenAI/credential")
			}
			cfg, err := parse([]byte(storesConfig), t.TempDir(), Options{Getenv: goodEnv, stores: f, allow1Password: true})
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Fatalf("error %v, want %q", err, c.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(cfg.Warnings, "\n"); strings.Contains(got, "exactly 128") != (c.warning != "") {
				t.Fatalf("warnings %q", got)
			}
		})
	}
}

func TestKeyStoreConfigErrors(t *testing.T) {
	for want, from := range map[string]string{
		"service is empty":            "from_keychain: {account: a}",
		"account is empty":            "from_keychain: {service: s}",
		"field path not found":        "from_keychain: {service: s, account: a, path: x}",
		"account has a control":       `from_keychain: {service: s, account: "a\nb"}`,
		"must look like op://":        "from_1password: Private/GitHub/token",
		"one-time passwords":          `from_1password: "op://v/i/f?attribute=otp"`,
		"exactly one of from_env":     "from_1password: op://v/i/f\n    from_env: GH",
		"from_keychain or value":      "from_keychain: {service: s, account: a}\n    from_1password: op://v/i/f",
		"set exactly one of from_env": "from_1password: \"\"",
	} {
		// The agent side does not read the value, but finds the mistake.
		for _, agentSide := range []bool{false, true} {
			f := &fakeStores{}
			_, err := parse([]byte("secrets:\n  - name: github\n    hosts: [a.com]\n    "+from+"\n"), "/", Options{Getenv: goodEnv, AgentSide: agentSide, stores: f, allow1Password: true})
			if err == nil || !strings.Contains(err.Error(), want) || len(f.read) != 0 {
				t.Errorf("%s: %v (read %q)", from, err, f.read)
			}
		}
	}
}

// The real reader, with a stand-in for op named by op_path. It gets the
// environment without KryptCode's other credentials.
func TestOpPathAndEnvironment(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in tool is a shell script")
	}
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "bin"), 0o755)
	script := "#!/bin/sh\nenv > " + dir + "/seen\nprintf 'value-of-%s' \"$3\" | tr '/:' '--'\n"
	if err := os.WriteFile(filepath.Join(dir, "bin", "op"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	keystoretest.ShowsKey(t)
	t.Setenv("GH", "ghp_1234567890")
	t.Setenv("ATOK", "agent-token-value")
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "ops_FAKE")
	p := filepath.Join(dir, "kryptcode.yaml")
	os.WriteFile(p, []byte("op_path: bin/op\nagents:\n  - name: a\n    token_env: ATOK\nsecrets:\n"+
		"  - {name: env, from_env: GH, hosts: [a.com]}\n  - {name: one, from_1password: op://v/i/f, hosts: [b.com]}\n"), 0o600)
	t.Chdir(dir)
	o := Options{Getenv: os.Getenv, allow1Password: true}
	if _, err := LoadWith("kryptcode.yaml", o); err != nil {
		t.Fatalf("a config named by a relative path: %v", err)
	}
	c, err := LoadWith(p, o)
	if err != nil {
		t.Fatal(err)
	}
	if v := string(c.Secrets.List()[1].Value); v != "value-of-op---v-i-f" {
		t.Fatalf("value %q", v)
	}
	seen, _ := os.ReadFile(filepath.Join(dir, "seen"))
	if s := string(seen); strings.Contains(s, "ghp_1234567890") || strings.Contains(s, "agent-token-value") || !strings.Contains(s, "OP_SERVICE_ACCOUNT_TOKEN=ops_FAKE") {
		t.Fatalf("op's environment:\n%s", s)
	}
}

// kryptcode check: the stores are looked at and not read.
func TestKeyStoresAreCheckedWithoutReading(t *testing.T) {
	f := &fakeStores{}
	o := Options{Getenv: goodEnv, stores: f, allow1Password: true, CheckStores: true, Reading: func(string, string) { t.Error("announced a read") }}
	c, err := parse([]byte(storesConfig), t.TempDir(), o)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.read) != 0 || len(c.NotRead) != 2 || c.NotRead["github"] != "the keychain" || c.NotRead["openai"] != "1Password" {
		t.Fatalf("read %v, not read %v", f.read, c.NotRead)
	}
	// A store that cannot work is an error, told once per store.
	f.notReady = errors.New("cannot work here")
	twice := storesConfig + "  - {name: again, from_1password: op://a/b/c, hosts: [b.com]}\n"
	_, err = parse([]byte(twice), t.TempDir(), o)
	if err == nil || strings.Count(err.Error(), "cannot work here") != 2 || len(f.read) != 0 {
		t.Fatalf("%v, read %v", err, f.read)
	}
	// Bad references are still found, before the stores are looked at.
	_, err = parse([]byte(strings.Replace(storesConfig, "op://", "", 1)), t.TempDir(), o)
	if err == nil || !strings.Contains(err.Error(), "must look like op://") || strings.Contains(err.Error(), "cannot work") {
		t.Fatal(err)
	}
}

// 1Password is off until it has been tried with the real app: whatever the
// config says and however it is loaded, its reader is not asked for anything.
func TestOnePasswordIsNotAvailable(t *testing.T) {
	const sec = "secrets:\n  - {name: x, hosts: [a.com], "
	for name, yaml := range map[string]string{
		"reference":           sec + "from_1password: op://v/i/f}\n",
		"bad reference":       sec + "from_1password: x}\n",
		"with op_path":        "op_path: /opt/op\n" + sec + "from_1password: op://v/i/f}\n",
		"op_path alone":       "op_path: /opt/op\n",
		"op_path, other key":  "op_path: /opt/op\n" + sec + "from_env: GH}\n",
		"next to another":     sec + "from_env: GH, from_1password: op://v/i/f}\n",
		"next to a good one":  sec + "from_keychain: {service: s, account: a}}\n  - {name: y, hosts: [b.com], from_1password: op://v/i/f}\n",
		"quoted key":          sec + "\"from_1password\": op://v/i/f}\n",
		"escaped key":         sec + "\"from_1p\\x61ssword\": op://v/i/f}\n",
		"through a merge key": "secrets:\n  - &a {name: x, hosts: [a.com], from_1password: op://v/i/f}\n  - {<<: *a, name: y}\n",
	} {
		for how, o := range map[string]Options{
			"run": {}, "check": {CheckStores: true}, "login": {SkipStores: true}, "exec": {AgentSide: true},
		} {
			f := &fakeStores{values: map[string]string{"s|a": "value-from-keychain", "op://v/i/f": "value-from-1password"}}
			o.Getenv, o.stores = goodEnv, f
			_, err := parse([]byte(yaml), t.TempDir(), o)
			if err == nil || !strings.Contains(err.Error(), "not available yet") {
				t.Errorf("%s, %s: %v", name, how, err)
			}
			if len(f.read) != 0 || f.looked != 0 {
				t.Errorf("%s, %s: read %q, looked for op %d times", name, how, f.read, f.looked)
			}
		}
	}
}
