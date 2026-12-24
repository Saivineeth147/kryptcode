// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build !darwin

// Package keystoretest keeps apart the tests of several packages on macOS.
package keystoretest

import "testing"

func ShowsKey(testing.TB) {}
