// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package fsutil

import (
	"os"
	"syscall"
)

func tryLock(path string) (*os.File, bool) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600) //nolint:gosec // a file in KryptCode's own folder
	if err != nil {
		return nil, false
	}
	err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) //nolint:gosec // a file descriptor is a small number
	if err != nil {
		_ = f.Close()
		return nil, err == syscall.EWOULDBLOCK || err == syscall.EINTR //nolint:errorlint // a plain errno
	}
	return f, false
}
