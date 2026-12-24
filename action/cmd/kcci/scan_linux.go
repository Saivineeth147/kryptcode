// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"io/fs"
	"os"
	"sync"
	"syscall"
)

// openFile opens a file without following a link or waiting on a pipe that
// took its place.
func openFile(p string) (*os.File, error) {
	return os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}

func ownFile(info fs.FileInfo) bool {
	if info == nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}

var rootDev = sync.OnceValues(func() (uint64, bool) {
	var st syscall.Stat_t
	err := syscall.Stat("/", &st)
	return st.Dev, err == nil
})

// unchangedSince reports whether a file is as it was at a time, going by
// the inode's change time. cp -p, tar and touch set only the modification
// time; the kernel sets the other one whenever a file is made, written or
// renamed. Another mounted file system can bring its own times along.
func unchangedSince(info fs.FileInfo, since int64) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.ModTime().Unix() >= since || st.Ctim.Sec >= since {
		return false
	}
	dev, ok := rootDev()
	return ok && st.Dev == dev
}

// nextData finds the next part of a sparse file at or after at that is not
// a hole, and moves f there. ok is false where the file system can't tell.
func nextData(f *os.File, at int64) (start, end int64, ok bool) {
	const seekData, seekHole = 3, 4
	start, err := f.Seek(at, seekData)
	if errors.Is(err, syscall.ENXIO) { // nothing but a hole, or the end
		end, err = f.Seek(0, 2)
		return max(at, end), max(at, end), err == nil
	}
	if err == nil {
		end, err = f.Seek(start, seekHole)
	}
	if err != nil {
		_, _ = f.Seek(at, 0)
		return 0, 0, false
	}
	_, err = f.Seek(start, 0)
	return start, end, err == nil && end > start
}
