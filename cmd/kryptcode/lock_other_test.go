// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build !darwin && (!linux || (!amd64 && !arm64))

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func lockProbe([]string) int { return 2 }

// Where there is no lock, asking for one must fail and start nothing.
func TestLockRefusedWhereMissing(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "kryptcode.yaml")
	os.WriteFile(cfg, []byte("agents:\n  - name: a\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "ca.pem"), []byte("not used"), 0o600)
	mark := filepath.Join(dir, "started")
	err := cmdExec([]string{"--config", cfg, "--agent", "a", "--lock", "--", os.Args[0], "-test.run=^$", "-test.testlogfile=" + mark})
	if err == nil || !strings.Contains(err.Error(), "The agent was not started") {
		t.Fatalf("got %v", err)
	}
	if fileExists(mark) {
		t.Fatal("the agent ran without the lock")
	}
}
