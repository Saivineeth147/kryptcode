// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"runtime"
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

// login and logout must not make anyone unlock a key store.
func TestSignInReadsNoKeyStore(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in tool is a shell script")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "op"), []byte("#!/bin/sh\ntouch "+dir+"/ran\n"), 0o755)
	p := filepath.Join(dir, "kryptcode.yaml")
	os.WriteFile(p, []byte("op_path: op\nsecrets:\n  - {name: x, from_1password: op://v/i/f, hosts: [a.com]}\n"), 0o600)
	if err := cmdLogout([]string{"--config", p, "none"}); err == nil || !strings.Contains(err.Error(), "no oauth connection") {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ran")); err == nil {
		t.Fatal("logout read 1Password")
	}
	if err := cmdCheck([]string{"--config", p}); err == nil || !strings.Contains(err.Error(), "is empty") {
		t.Fatal(err)
	}
}
