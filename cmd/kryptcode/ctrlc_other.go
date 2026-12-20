// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package main

// allowCtrlC: on Unix, signal.Notify already undoes an ignored SIGINT.
func allowCtrlC() {}
