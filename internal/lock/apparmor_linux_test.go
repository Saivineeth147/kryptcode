// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build amd64 || arm64

package lock

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOwnProfile(t *testing.T) {
	for label, want := range map[string]bool{
		"kryptcode (unconfined)\n": true, "a b (unconfined)": true,
		"unconfined\n": false, "kryptcode (enforce)": false, "docker-default (enforce)\n": false, "": false,
	} {
		if got := ownProfile(label); got != want {
			t.Errorf("%q: got %v", label, got)
		}
	}
}

func TestChangeable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can change everything")
	}
	dir := t.TempDir()
	mine := filepath.Join(dir, "kryptcode")
	if err := os.WriteFile(mine, nil, 0o500); err != nil {
		t.Fatal(err)
	}
	if got := changeable(mine); got != mine {
		t.Errorf("a file of this user's: got %q", got)
	}
	if got := changeable("/bin/sh"); got != "" {
		t.Errorf("/bin/sh: got %q", got)
	}
	if got := changeable(filepath.Join(dir, "none")); got == "" {
		t.Error("a missing file passed")
	}
	if got := changeable("/tmp"); got != "/tmp" {
		t.Errorf("a folder that everyone can write to: got %q", got)
	}
}
