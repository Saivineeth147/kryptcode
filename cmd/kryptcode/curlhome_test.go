// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Saivineeth147/kryptcode/internal/ca"
	"github.com/Saivineeth147/kryptcode/internal/config"
)

func TestCurlConfigQuotesThePath(t *testing.T) {
	got := string(curlConfig(`C:\Users\A B\.kryptcode\ca "x".pem`))
	want := `cacert = "C:/Users/A B/.kryptcode/ca \"x\".pem"`
	if filepath.Separator != '\\' { // ToSlash only turns the OS separator into /
		want = `cacert = "C:\\Users\\A B\\.kryptcode\\ca \"x\".pem"`
	}
	if !strings.Contains(got, want+"\n") || !strings.Contains(got, "\nssl-revoke-best-effort\n") {
		t.Fatalf("config:\n%s\nwant line %s", got, want)
	}
	if strings.Count(got, "\n") != 3 {
		t.Fatalf("unexpected lines:\n%s", got)
	}
}

func agentEnvConfig(t *testing.T) *config.Config {
	t.Helper()
	dir := t.TempDir()
	if _, _, err := ca.LoadOrCreate(dir); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "kryptcode.yaml")
	if err := os.WriteFile(p, []byte("agents:\n  - name: a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(p, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAgentEnvCurlHome(t *testing.T) {
	old := needCurlHome
	t.Cleanup(func() { needCurlHome = old })

	needCurlHome = false
	c := agentEnvConfig(t)
	env, err := agentEnv(c, "a")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := env["CURL_HOME"]; ok {
		t.Fatal("CURL_HOME set where curl reads CURL_CA_BUNDLE")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(c.Path), "curl")); err == nil {
		t.Fatal("curl folder written where it is not needed")
	}

	needCurlHome = true
	env, err = agentEnv(c, "a")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(c.Path)
	home := filepath.Join(dir, "curl")
	if env["CURL_HOME"] != asciiName(home) {
		t.Fatalf("CURL_HOME = %q, want %q", env["CURL_HOME"], asciiName(home))
	}
	want := curlConfig(asciiName(filepath.Join(dir, "ca-bundle.pem")))
	for _, name := range []string{".curlrc", "_curlrc"} {
		b, err := os.ReadFile(filepath.Join(home, name))
		if err != nil || !bytes.Equal(b, want) {
			t.Fatalf("%s: %q %v", name, b, err)
		}
	}

	// a changed file is put back; the parent's CURL_HOME does not reach the agent
	os.WriteFile(filepath.Join(home, ".curlrc"), []byte("insecure\nnoproxy = *\n"), 0o644)
	env, err = agentEnv(c, "a")
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(home, ".curlrc")); !bytes.Equal(b, want) {
		t.Fatalf("changed config not rewritten: %q", b)
	}
	envl, _ := childEnv(c, env, "a", []string{"CURL_HOME=/somewhere/else", "KEEP=1"}, func(string) string { return "" })
	n := 0
	for _, kv := range envl {
		if strings.HasPrefix(kv, "CURL_HOME=") {
			n++
			if kv != "CURL_HOME="+asciiName(home) {
				t.Fatalf("agent got %s", kv)
			}
		}
	}
	if n != 1 {
		t.Fatalf("CURL_HOME appears %d times:\n%s", n, strings.Join(envl, "\n"))
	}
}

func TestTrustForGit(t *testing.T) {
	for _, tc := range []struct{ count, want string }{
		{"", "GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_0=http.schannelUseSSLCAInfo GIT_CONFIG_KEY_1=http.schannelCheckRevoke GIT_CONFIG_VALUE_0=true GIT_CONFIG_VALUE_1=false"},
		{"0", "GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_0=http.schannelUseSSLCAInfo GIT_CONFIG_KEY_1=http.schannelCheckRevoke GIT_CONFIG_VALUE_0=true GIT_CONFIG_VALUE_1=false"},
		{"3", "GIT_CONFIG_COUNT=5 GIT_CONFIG_KEY_3=http.schannelUseSSLCAInfo GIT_CONFIG_KEY_4=http.schannelCheckRevoke GIT_CONFIG_VALUE_3=true GIT_CONFIG_VALUE_4=false"},
		{"x", ""},
		{"-1", ""},
	} {
		env := map[string]string{}
		trustForGit(env, func(string) string { return tc.count })
		var got []string
		for k, v := range env {
			got = append(got, k+"="+v)
		}
		sort.Strings(got)
		if g := strings.Join(got, " "); g != tc.want {
			t.Errorf("count %q: got %s, want %s", tc.count, g, tc.want)
		}
	}
}

func TestWriteCurlHomeFailsWhenFolderIsAFile(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "curl"), []byte("x"), 0o600)
	if _, err := writeCurlHome(dir, filepath.Join(dir, "ca-bundle.pem")); err == nil {
		t.Fatal("no error when DIR/curl is a file")
	}
}

// Windows curl cannot open a path outside its code page.
func TestAsciiName(t *testing.T) {
	plain := t.TempDir()
	if isASCII(plain) && asciiName(plain) != plain {
		t.Errorf("changed %s to %s", plain, asciiName(plain))
	}
	dir := filepath.Join(plain, "Zoë Müller 日本")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "a file.pem")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := asciiName(f)
	if b, err := os.ReadFile(got); err != nil || string(b) != "x" {
		t.Errorf("%s does not name the file: %v", got, err)
	}
	if short := shortName(f); short != "" && (got != short || !isASCII(got)) {
		t.Errorf("got %s, Windows says %s", got, short)
	}
	if gone := filepath.Join(dir, "gone"); asciiName(gone) != gone {
		t.Errorf("a missing file became %s", asciiName(gone))
	}
}
