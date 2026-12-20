// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import "testing"

func TestAllowCtrlCFindsTheCall(t *testing.T) {
	if err := procSetConsoleCtrlHandler.Find(); err != nil {
		t.Fatal(err)
	}
	// ignore Ctrl-C as a parent may have, then undo it; both calls must succeed
	if r, _, err := procSetConsoleCtrlHandler.Call(0, 1); r == 0 {
		t.Fatal(err)
	}
	allowCtrlC()
	if r, _, err := procSetConsoleCtrlHandler.Call(0, 0); r == 0 {
		t.Fatal(err)
	}
}
