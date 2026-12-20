// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import "syscall"

var procSetConsoleCtrlHandler = syscall.NewLazyDLL("kernel32.dll").NewProc("SetConsoleCtrlHandler")

// allowCtrlC turns Ctrl-C handling back on for this process and the
// processes it starts. A parent can start a process with Ctrl-C ignored, and
// children inherit that, so `run` would not stop on Ctrl-C and an agent under
// `exec` would not get it. On Unix, Go does the same for an ignored SIGINT
// once signal.Notify asks for it.
func allowCtrlC() {
	_, _, _ = procSetConsoleCtrlHandler.Call(0, 0)
}
