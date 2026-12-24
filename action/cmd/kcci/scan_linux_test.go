// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func sameDev(info fs.FileInfo, dev uint64) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Dev == dev
}

func TestScanAge(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "old.txt")
	write(t, p, scanKey)
	past := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(p, past, past); err != nil {
		t.Fatal(err)
	}
	since := func(d time.Duration) string { return strconv.FormatInt(time.Now().Add(d).Unix(), 10) }
	// As cp -p, tar and touch -d leave it: made now, dated the day before.
	if found, out := runScan(t, "--since", since(-time.Minute), dir); !found {
		t.Errorf("a new file with an old date was left out: %s", out)
	}
	// Files that really did not change are left out, and counted, if they
	// are on the root file system.
	root, ok := rootDev()
	info, err := os.Lstat(p)
	if err != nil || !ok {
		t.Fatal(err, ok)
	}
	left := unchangedSince(info, time.Now().Add(time.Hour).Unix())
	if sameDev(info, root) != left {
		t.Errorf("on the root file system %v, left out %v", !left, left)
	}
	found, out := runScan(t, "--since", since(time.Hour), dir)
	if found == left || left != strings.Contains(out, "1 unchanged since the start") || !strings.Contains(out, "scan complete") {
		t.Errorf("left out %v: found %v, %s", left, found, out)
	}
}
