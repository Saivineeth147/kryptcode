// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build !darwin

// Package keystoretest keeps apart the tests of several packages on macOS.
package keystoretest

import "testing"

// ShowsKey does nothing here.
func ShowsKey(testing.TB) {}
