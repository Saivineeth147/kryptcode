// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package main

import "os/exec"

const runsBatch = false

func shortName(string) string { return "" }

func throughShell(*exec.Cmd, string) error { return nil }
