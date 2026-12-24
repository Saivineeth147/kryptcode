// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Package fsutil holds the file helpers that every package storing
// secrets uses, so private files are written and checked the same way.
package fsutil

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// WriteFileAtomic writes data to path through a temporary file in the same
// directory, so readers never see a half-written file and a private file
// is never readable by others, even briefly.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	var id [8]byte
	rand.Read(id[:])
	tmp, err := createPrivate(filepath.Join(filepath.Dir(path), ".tmp-"+hex.EncodeToString(id[:])), mode)
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return rename(tmp.Name(), path)
}

// rename replaces a file. Windows refuses while another program has it open,
// be it a second kryptcode that reads it or a virus scanner, so there it
// tries again for up to a second.
func rename(from, to string) error {
	err := os.Rename(from, to)
	for i := 0; err != nil && runtime.GOOS == "windows" && i < 50; i++ {
		time.Sleep(20 * time.Millisecond)
		err = os.Rename(from, to)
	}
	return err
}

// OpenAppend opens a private file to add to it, and makes it if it is not
// there.
func OpenAppend(path string) (*os.File, error) {
	if f, err := createPrivate(path, 0o600); err == nil {
		if err := f.Close(); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	return os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
}

// Lock keeps other KryptCode processes that lock the same path out until
// unlock is called. The file holds nothing and stays. Where locking does not
// work, or somebody holds the lock for seconds, it goes on without.
func Lock(path string) (unlock func()) {
	for range 250 {
		f, busy := tryLock(path)
		if f != nil {
			return func() { _ = f.Close() }
		}
		if !busy {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return func() {}
}
