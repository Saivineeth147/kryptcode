// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// exec and env keep the credentials of 1Password's own tool from an agent
// when KryptCode reads keys from there, and leave them alone otherwise.
func TestVaultCredentialsStayOut(t *testing.T) {
	for _, v := range []string{"OP_SERVICE_ACCOUNT_TOKEN", "OP_CONNECT_TOKEN", "OP_SESSION_my_account"} {
		t.Setenv(v, "ops_FAKE")
	}
	t.Setenv("OP_ACCOUNT", "kept")
	for from, hidden := range map[string]bool{"from_1password: op://v/i/f": true, "from_env: GH": false} {
		p := filepath.Join(t.TempDir(), "kryptcode.yaml")
		os.WriteFile(p, []byte("agents:\n  - name: a\nsecrets:\n  - {name: x, "+from+", hosts: [a.com]}\n"), 0o600)
		c, err := loadAgentSide(p)
		if err != nil {
			t.Fatal(err)
		}
		list, _ := childEnv(c, nil, "a", os.Environ(), os.Getenv)
		env := strings.Join(list, "\n")
		if got := !strings.Contains(env, "ops_FAKE"); got != hidden || !strings.Contains(env, "OP_ACCOUNT=kept") {
			t.Errorf("%s: vault credentials hidden: %v, want %v", from, got, hidden)
		}
	}
}

// TestSelfHelper is kryptcode itself, for runSelf.
func TestSelfHelper(t *testing.T) {
	if os.Getenv("KRYPTCODE_TEST_SELF") == "" {
		t.Skip("only as a child process")
	}
	i := slices.Index(os.Args, "--")
	os.Args = append(os.Args[:1:1], os.Args[i+1:]...)
	main()
	os.Exit(0)
}

// runSelf runs kryptcode in a process of its own and returns all it prints.
func runSelf(t *testing.T, args []string) string {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestSelfHelper$", "--"}, args...)...)
	cmd.Env = append(os.Environ(), "KRYPTCODE_TEST_SELF=1", "OP_SERVICE_ACCOUNT_TOKEN=", "OP_CONNECT_TOKEN=")
	out, _ := cmd.CombinedOutput()
	return string(out)
}

// Only run and check --read-keys may start op: 1Password approves it for the
// whole terminal window, and an agent may be started there next (F-90).
func TestWhichCommandsReadKeyStores(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in tool is a shell script")
	}
	dir := t.TempDir()
	ran := filepath.Join(dir, "ran")
	os.WriteFile(filepath.Join(dir, "op"), []byte("#!/bin/sh\necho x >> "+ran+"\nprintf sk-FAKE-from-op\n"), 0o755)
	p := filepath.Join(dir, "kryptcode.yaml")
	os.WriteFile(p, []byte("require_agent_auth: false\nop_path: op\nagents:\n  - name: a\nsecrets:\n  - {name: x, from_1password: op://v/i/f, hosts: [a.com], export_as: [K]}\n"), 0o600)
	for _, args := range [][]string{
		{"check"},
		{"check", "--json"},
		{"doctor"},
		{"env", "--agent", "a"},
		{"exec", "--agent", "a", "--", "true"},
		{"why", "https://a.com/"},
		{"login", "none"},
		{"logout", "none"},
		{"ca"},
		{"init"},
	} {
		out := runSelf(t, append([]string{args[0], "--config", p}, args[1:]...))
		if _, err := os.Stat(ran); err == nil {
			t.Fatalf("%v started op: %s", args, out)
		}
		if args[0] == "check" && !strings.Contains(out, "not read from 1Password") {
			t.Errorf("%v does not say that the key was not read: %s", args, out)
		}
	}
	for _, args := range [][]string{{"check", "--read-keys"}, {"check", "--read-keys", "--json"}} {
		os.Remove(ran)
		out := runSelf(t, append([]string{args[0], "--config", p}, args[1:]...))
		if _, err := os.Stat(ran); err != nil || strings.Contains(out, "not read") || strings.Contains(out, "sk-FAKE") ||
			strings.Count(out, "start your agents in another window") != 1 {
			t.Errorf("%v: op ran: %v; %s", args, err == nil, out)
		}
	}
	// Without op, check still says what run would trip over.
	os.Remove(filepath.Join(dir, "op"))
	if out := runSelf(t, []string{"check", "--config", p}); !strings.Contains(out, "cannot be used") {
		t.Error(out)
	}
}

// A missing file that the config names is not a missing config.
func TestMissingFileIsNotMissingConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "kryptcode.yaml")
	os.WriteFile(p, []byte("agents:\n  - {name: a, token_file: gone}\n"), 0o600)
	for _, args := range [][]string{{"check"}, {"check", "--json"}, {"doctor"}, {"why", "https://a.com/"}} {
		out := runSelf(t, append([]string{args[0], "--config", p}, args[1:]...))
		if strings.Contains(out, "no config at") || !strings.Contains(out, "gone") {
			t.Errorf("%v: %s", args, out)
		}
		os.Rename(p, p+".x")
		if out := runSelf(t, append([]string{args[0], "--config", p}, args[1:]...)); !strings.Contains(out, "no config at") {
			t.Errorf("%v without a config: %s", args, out)
		}
		os.Rename(p+".x", p)
	}
}
