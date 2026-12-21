// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// capture runs the command with stdout redirected and returns its output
// and exit code.
func capture(t *testing.T, args ...string) (string, int) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	// Read while the command writes: a pipe holds little (4 KB on Windows),
	// and a write to a full pipe nobody reads blocks for ever.
	done := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(r)
		done <- b
	}()
	old := os.Stdout
	os.Stdout = w
	code := runMain("scan", args)
	os.Stdout = old
	_ = w.Close()
	return string(<-done), code
}

func TestScanExitCodes(t *testing.T) {
	bad := filepath.Join("..", "..", "internal", "scan", "testdata", "bad-claude-comment")
	safe := filepath.Join("..", "..", "internal", "scan", "testdata", "safe-kryptcode")
	cases := []struct {
		args []string
		want int
	}{
		{[]string{bad}, 1},                      // medium finding, default --fail-on medium
		{[]string{"--fail-on", "high", bad}, 0}, // below the bar
		{[]string{bad, "--fail-on", "none"}, 0}, // flags after the path
		{[]string{"--ignore", "agent-reads-outsider-text", bad}, 0},
		{[]string{"--min-severity", "high", bad}, 0}, // hidden findings do not fail
		{[]string{safe}, 0},
		{[]string{"--format", "xml", bad}, 2},
		{[]string{"--fail-on", "severe", bad}, 2},
		{[]string{"--ignore", "no-such-rule", bad}, 2},
		{[]string{filepath.Join(t.TempDir(), "missing")}, 2},
	}
	for _, c := range cases {
		if _, got := capture(t, c.args...); got != c.want {
			t.Errorf("scan %v: exit %d, want %d", c.args, got, c.want)
		}
	}
}

func TestScanFormats(t *testing.T) {
	file := filepath.Join("..", "..", "internal", "scan", "testdata", "bad-cli-yolo", ".github", "workflows", "agent.yml")
	out, code := capture(t, "--format", "json", file)
	if code != 1 {
		t.Fatalf("exit %d", code)
	}
	var res struct {
		Files    []string
		Findings []struct{ Rule, Severity, Path string }
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	// A single file still gets a path relative to its repository.
	if len(res.Findings) != 2 || res.Findings[0].Path != ".github/workflows/agent.yml" || res.Findings[0].Severity != "critical" {
		t.Fatalf("%+v", res)
	}
	out, _ = capture(t, "--format", "sarif", file)
	if !strings.Contains(out, `"version": "2.1.0"`) || !strings.Contains(out, "outsider-starts-agent") {
		t.Fatalf("%s", out)
	}
	out, code = capture(t, "--list-rules")
	if code != 0 || !strings.Contains(out, "agent-runs-pr-code") {
		t.Fatalf("%d %s", code, out)
	}
}

func TestScanEmptyRepo(t *testing.T) {
	out, code := capture(t, t.TempDir())
	if code != 0 || !strings.Contains(out, "No AI agents found") {
		t.Fatalf("%d %s", code, out)
	}
}
