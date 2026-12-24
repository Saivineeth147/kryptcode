// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package fsutil

import (
	"os"
	"syscall"
)

const sharingViolation = syscall.Errno(32)

// tryLock opens the file so that nobody else can open it meanwhile.
func tryLock(path string) (*os.File, bool) {
	h, err := syscall.CreateFile(utf16(path), syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err == sharingViolation //nolint:errorlint // a plain errno
	}
	return os.NewFile(uintptr(h), path), false
}
