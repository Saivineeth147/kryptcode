// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"testing"

	"github.com/Saivineeth147/kryptcode/internal/lock"
)

// testCLI as its name makes the test binary behave as kryptcode itself.
const testCLI = "kryptcode-under-test"

func TestMain(m *testing.M) {
	if code, ok := lock.Stage(os.Args); ok {
		os.Exit(code)
	}
	if os.Args[0] == testCLI {
		checkPlace = func() error { return nil }
		os.Exit(runMain(os.Args[1], os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == "lock-probe" {
		os.Exit(lockProbe(os.Args[2:]))
	}
	os.Exit(m.Run())
}
