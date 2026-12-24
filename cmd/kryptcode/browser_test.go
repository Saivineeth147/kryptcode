// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/config"
)

// The browser that login opens stays around, and must not hold the keys.
func TestBrowserGetsNoCredentials(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "env")
	for _, name := range []string{"open", "xdg-open"} {
		os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\nenv > '"+out+".new'; mv '"+out+".new' '"+out+"'\n"), 0o755)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	t.Setenv("REAL_X", "real-value-0123456789")
	t.Setenv("COPY_X", "Bearer real-value-0123456789")
	t.Setenv("TOKEN_X", "t0123456789abcdef0123456789")
	t.Setenv("KEEP_X", "kept")
	c, err := config.Parse([]byte("agents: [{name: a, token_env: TOKEN_X}]\nsecrets: [{name: x, from_env: REAL_X, hosts: [example.com]}]\n"), dir, os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	openBrowser("https://example.com", credentialVars(c))
	for range 100 {
		if fileExists(out) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	b, _ := os.ReadFile(out)
	if !strings.Contains(string(b), "KEEP_X=kept") || strings.Contains(string(b), "real-value") || strings.Contains(string(b), "TOKEN_X") {
		t.Errorf("got:\n%s", b)
	}
}
