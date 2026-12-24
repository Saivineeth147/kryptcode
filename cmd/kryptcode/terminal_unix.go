// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build linux || darwin

package main

import (
	"os"
	"syscall"
	"unsafe"
)

// isTerminal reports whether somebody can type into f. /dev/null, which is
// what service managers give a program, is a device but no terminal.
func isTerminal(f *os.File) bool {
	var t syscall.Termios
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), getTerminal, uintptr(unsafe.Pointer(&t))) //nolint:gosec // the call fills t
	return e == 0
}
