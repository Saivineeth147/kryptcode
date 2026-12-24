// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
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
	if out := os.Getenv("KRYPTCODE_TEST_ARGS"); out != "" {
		b, _ := json.Marshal(os.Args[1:])
		if err := os.WriteFile(out, b, 0o600); err != nil {
			os.Exit(3)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}
