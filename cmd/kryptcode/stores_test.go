// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// exec and env keep what opens 1Password from an agent, whatever the config
// says.
func TestVaultCredentialsStayOut(t *testing.T) {
	for _, v := range []string{"OP_SERVICE_ACCOUNT_TOKEN", "OP_CONNECT_TOKEN", "OP_SESSION_my_account"} {
		t.Setenv(v, "ops_FAKE")
	}
	t.Setenv("OP_ACCOUNT", "kept")
	p := filepath.Join(t.TempDir(), "kryptcode.yaml")
	os.WriteFile(p, []byte("agents:\n  - name: a\n"), 0o600)
	c, err := loadAgentSide(p)
	if err != nil {
		t.Fatal(err)
	}
	list, drop := childEnv(c, nil, "a", os.Environ(), os.Getenv)
	env := strings.Join(list, "\n")
	if strings.Contains(env, "ops_FAKE") || !strings.Contains(env, "OP_ACCOUNT=kept") || !slices.Contains(drop, dropped{"OP_SESSION_my_account", "it opens 1Password"}) {
		t.Errorf("dropped %v", drop)
	}
	runSelf(t, []string{"init", "--config", p})
	if out := runSelf(t, []string{"env", "--config", p, "--agent", "a"}); strings.Contains(out, "ops_FAKE") || !strings.Contains(out, "unset OP_CONNECT_TOKEN\n") {
		t.Errorf("env: %s", out)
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
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second) // run would go on
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestSelfHelper$", "--"}, args...)...)
	cmd.Env = append(os.Environ(), "KRYPTCODE_TEST_SELF=1")
	out, _ := cmd.CombinedOutput()
	return string(out)
}

// No command, flag or config starts 1Password's op: that is off until it has
// been tried with the real app. op sits everywhere a config or PATH can name.
func TestNothingStartsOp(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in tool is a shell script")
	}
	dir := t.TempDir()
	ran, op := filepath.Join(dir, "ran"), filepath.Join(dir, "op")
	os.WriteFile(op, []byte("#!/bin/sh\necho x >> "+ran+"\nprintf sk-FAKE-from-op\n"), 0o755)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("OP", op)
	t.Setenv("GH", "ghp_FAKE_1234567890")
	if out, _ := exec.Command("op").Output(); string(out) != "sk-FAKE-from-op" || os.Remove(ran) != nil {
		t.Fatal("the stand-in does not work")
	}
	const agent = "listen: 127.0.0.1:0\nrequire_agent_auth: false\nagents:\n  - name: a\n"
	const from1 = "secrets:\n  - {name: x, from_1password: op://v/i/f, hosts: [a.com], export_as: [K]}\n"
	const fromEnv = "secrets:\n  - {name: x, from_env: GH, hosts: [a.com]}\n"
	for i, yaml := range []string{
		agent + from1,
		"op_path: op\n" + agent + from1,
		"op_path: " + op + "\n" + agent + from1,
		"op_path: $OP\n" + agent + from1,
		"op_path: op\n" + agent + fromEnv,
		"op_path: op\n" + agent,
	} {
		p := filepath.Join(dir, "kryptcode.yaml")
		os.WriteFile(p, []byte(yaml), 0o600)
		for _, args := range [][]string{
			{"run"},
			{"check"},
			{"check", "--json"},
			{"check", "--read-keys"},
			{"check", "--read-keys", "--json"},
			{"doctor"},
			{"env", "--agent", "a"},
			{"exec", "--agent", "a", "--", "true"},
			{"why", "https://a.com/"},
			{"login", "x"},
			{"logout", "x"},
		} {
			out := runSelf(t, append([]string{args[0], "--config", p}, args[1:]...))
			if !strings.Contains(out, "not available yet") {
				t.Errorf("config %d, %v: %s", i, args, out)
			}
			if _, err := os.Stat(ran); err == nil {
				t.Fatalf("config %d, %v started op: %s", i, args, out)
			}
		}
	}
}

// check leaves the keychain alone unless told otherwise.
func TestCheckDoesNotReadTheKeychain(t *testing.T) {
	p := filepath.Join(t.TempDir(), "kryptcode.yaml")
	os.WriteFile(p, []byte("agents:\n  - name: a\nsecrets:\n  - {name: x, from_keychain: {service: no such service, account: a}, hosts: [a.com]}\n"), 0o600)
	for _, args := range [][]string{{}, {"--json"}, {"--read-keys"}} {
		out, want := runSelf(t, append([]string{"check", "--config", p}, args...)), "not read from the keychain"
		if runtime.GOOS != "darwin" {
			want = "exists only on macOS"
		} else if slices.Contains(args, "--read-keys") {
			want = "no such item"
		}
		if !strings.Contains(out, want) {
			t.Errorf("check %v: %s", args, out)
		}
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
