// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package fsutil

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteAtomicAndCheckPrivate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "secret")
	if err := WriteFileAtomic(p, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(p, []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if string(b) != "two" {
		t.Fatalf("got %q", b)
	}
	if err := CheckPrivate(p); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(filepath.Dir(p))
	if len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}
	if runtime.GOOS == "windows" {
		t.Skip("mode bits do not describe access on Windows")
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CheckPrivate(p); err == nil {
		t.Fatal("world-readable file accepted")
	}
	if err := CheckPrivate(filepath.Join(filepath.Dir(p), "missing")); err == nil {
		t.Fatal("missing file accepted")
	}
}
