// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package fsutil

import (
	"os"
	"path/filepath"
	"runtime"
	"sync"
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

// Two copies of KryptCode that start at the same moment write and read the
// same files.
func TestWriteAtomicWhileOthersRead(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := WriteFileAtomic(p, []byte("text"), 0o600); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 40 {
				if b, err := os.ReadFile(p); err == nil && string(b) != "text" {
					t.Errorf("read %q", b)
				}
				if err := WriteFileAtomic(p, []byte("text"), 0o600); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
}

func TestLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.lock")
	unlock := Lock(path)
	if f, busy := tryLock(path); f != nil || !busy {
		t.Fatalf("locked twice: %v %v", f, busy)
	}
	unlock()
	f, busy := tryLock(path)
	if f == nil || busy {
		t.Fatal("still locked")
	}
	f.Close()
	Lock(filepath.Join(t.TempDir(), "missing", "x.lock"))() // goes on without
}
