// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package fsutil

import (
	"fmt"
	"os"
)

// CheckPrivate returns an error if other users can read path.
func CheckPrivate(path string) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s is readable by other users (mode %v); run: chmod 600 %s", path, st.Mode().Perm(), path)
	}
	return nil
}

// Note is for Windows, where CheckPrivate accepts more.
func Note(string) string { return "" }

// MkdirPrivate makes a folder, and those above it that are missing, for the
// current user alone. A folder that is there stays as it is.
func MkdirPrivate(dir string) error { return os.MkdirAll(dir, 0o700) }

// createPrivate makes a file that must not exist yet.
func createPrivate(path string, mode os.FileMode) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(mode); err != nil { // whatever the umask says
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	return f, nil
}

// Exposed finds nothing: it is for Windows, where a folder outside the user's
// own lets others in by default. So are Mine and Close.
func Exposed(string, bool) (everybody, named string, err error) { return "", "", nil }

// BadPlace finds nothing.
func BadPlace(string) string { return "" }

// Mine is always true.
func Mine(string) bool { return true }

// Close does nothing.
func Close(string, bool) error { return nil }

// CanProtect finds nothing: CheckPrivate refuses a file whose mode cannot be
// set.
func CanProtect(string) error { return nil }
