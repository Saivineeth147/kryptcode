// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"strings"
	"testing"
)

func TestLogRedactsEveryLine(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, func(s string) string { return strings.ReplaceAll(s, "REALSECRET", "kcp_x") })
	l.Log(Event{Agent: "a", Host: "h", Decision: "deny", Error: "dial https://h/?k=REALSECRET failed", Path: "/REALSECRET"})
	if strings.Contains(buf.String(), "REALSECRET") || !strings.Contains(buf.String(), "kcp_x") {
		t.Fatalf("got %s", buf.String())
	}
}
