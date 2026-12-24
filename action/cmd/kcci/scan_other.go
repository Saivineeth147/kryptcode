// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package main

import (
	"io/fs"
	"os"
)

// The action runs on Linux only. Elsewhere, for the tests, every file is
// read and none is taken as unchanged.

func openFile(p string) (*os.File, error) { return os.Open(p) }

func ownFile(fs.FileInfo) bool { return true }

func unchangedSince(fs.FileInfo, int64) bool { return false }

func nextData(*os.File, int64) (start, end int64, ok bool) { return 0, 0, false }
