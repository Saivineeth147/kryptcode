// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Package keystoretest keeps apart the tests of several packages, which go
// test runs at the same time. macOS shows every program the environment of
// the others, and exec --lock does not start while one shows a key there. So
// a test that gives a program such a variable holds up the tests of the lock.
package keystoretest

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// ShowsKey is for a test that runs a program with a key in its environment.
// It waits until no test of the lock runs.
func ShowsKey(t testing.TB) { hold(t, syscall.LOCK_EX) }

// NeedsNoKeyShown is for a test of the lock. Several can run at a time.
func NeedsNoKeyShown(t testing.TB) { hold(t, syscall.LOCK_SH) }

func hold(t testing.TB, how int) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(os.TempDir(), "kryptcode-tests.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() }) // ends the lock too
	for err = syscall.EINTR; errors.Is(err, syscall.EINTR); {
		err = syscall.Flock(int(f.Fd()), how)
	}
	if err != nil {
		t.Fatal(err)
	}
}
