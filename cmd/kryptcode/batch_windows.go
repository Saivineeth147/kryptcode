// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"syscall"
	"unsafe"
)

const runsBatch = true

var procGetSystemDirectory = syscall.NewLazyDLL("kernel32.dll").NewProc("GetSystemDirectoryW")

var procGetShortPathName = syscall.NewLazyDLL("kernel32.dll").NewProc("GetShortPathNameW")

// shortName returns the 8.3 name of a path that exists, or nothing.
func shortName(path string) string {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return ""
	}
	// 32767 is the longest path there is.
	b := make([]uint16, 32768)
	n, _, _ := procGetShortPathName.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&b[0])), uintptr(len(b))) //nolint:gosec // the call needs the addresses
	if n == 0 || int(n) >= len(b) {
		return ""
	}
	return syscall.UTF16ToString(b[:n])
}

// throughShell makes cmd start Windows' own cmd.exe with this command line.
func throughShell(cmd *exec.Cmd, line string) error {
	var dir [syscall.MAX_PATH + 1]uint16
	n, _, err := procGetSystemDirectory.Call(uintptr(unsafe.Pointer(&dir[0])), uintptr(len(dir))) //nolint:gosec // the call needs the buffer's address
	if n == 0 || int(n) >= len(dir) {
		return fmt.Errorf("cannot find the Windows system folder: %w", err)
	}
	cmd.Path = filepath.Join(syscall.UTF16ToString(dir[:n]), "cmd.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: line}
	return nil
}
