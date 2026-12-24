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

// F-111: every format says what could not be read, and the exit status stays
// the same unless the user asks for another.
func TestScanSaysWhatItCouldNotRead(t *testing.T) {
	repo := func(files map[string]string) string {
		dir := t.TempDir()
		for name, text := range files {
			p := filepath.Join(dir, ".github", "workflows", name)
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	const fine = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n"
	const calls = "on: push\njobs:\n  a:\n    uses: other/repo/.github/workflows/x.yml@v1\n"
	const action = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ./missing\n"
	const broken = "on: [push\njobs: {"
	const agent = "on: issues\njobs:\n  a:\n    runs-on: ubuntu-latest\n    env: {KEY: \"${{ secrets.KEY }}\"}\n    steps:\n      - run: aider --yes-always\n"
	for name, c := range map[string]struct {
		dirs           []string
		unread         int
		status, strict int
	}{
		"nothing to say":     {[]string{repo(map[string]string{"a.yml": fine})}, 0, 0, 0},
		"no workflows":       {[]string{t.TempDir()}, 0, 0, 0},
		"a called workflow":  {[]string{repo(map[string]string{"a.yml": calls})}, 1, 0, 2},
		"a missing action":   {[]string{repo(map[string]string{"a.yml": action})}, 1, 0, 2},
		"a broken workflow":  {[]string{repo(map[string]string{"a.yml": fine, "b.yml": broken})}, 1, 0, 2},
		"only broken":        {[]string{repo(map[string]string{"b.yml": broken})}, 1, 2, 2},
		"with a finding":     {[]string{repo(map[string]string{"a.yml": agent, "b.yml": action})}, 1, 1, 1},
		"two repositories":   {[]string{repo(map[string]string{"a.yml": calls}), repo(map[string]string{"a.yml": action})}, 2, 0, 2},
		"a file, not a repo": {[]string{filepath.Join(repo(map[string]string{"a.yml": calls}), ".github", "workflows", "a.yml")}, 1, 0, 2},
	} {
		for _, format := range []string{"text", "json", "sarif"} {
			out, status := capture(t, append([]string{"--format", format}, c.dirs...)...)
			if status != c.status {
				t.Errorf("%s, %s: exit %d, want %d", name, format, status, c.status)
			}
			if _, status := capture(t, append([]string{"--fail-on-incomplete", "--format", format}, c.dirs...)...); status != c.strict {
				t.Errorf("%s, %s, --fail-on-incomplete: exit %d, want %d", name, format, status, c.strict)
			}
			got := 0
			switch format {
			case "text":
				got = strings.Count(out, "note: not checked: ") + strings.Count(out, "error: ")
			case "json":
				var res struct {
					Errors  []string
					NotRead []any `json:"not_read"`
				}
				if err := json.Unmarshal([]byte(out), &res); err != nil {
					t.Fatal(err)
				}
				got = len(res.Errors) + len(res.NotRead)
			case "sarif":
				var doc struct {
					Runs []struct {
						Results     []any
						Invocations []struct {
							ExecutionSuccessful        *bool
							ToolExecutionNotifications []struct{ Message struct{ Text string } }
						}
					}
				}
				if err := json.Unmarshal([]byte(out), &doc); err != nil {
					t.Fatal(err)
				}
				run := doc.Runs[0]
				if len(run.Invocations) != 1 || run.Invocations[0].ExecutionSuccessful == nil || *run.Invocations[0].ExecutionSuccessful != (c.status != 2) {
					t.Fatalf("%s: %s", name, out)
				}
				for _, n := range run.Invocations[0].ToolExecutionNotifications {
					if n.Message.Text != "" {
						got++
					}
				}
				if len(run.Results) > 0 != (c.status == 1) {
					t.Errorf("%s: what could not be read became a result: %s", name, out)
				}
			}
			if got != c.unread {
				t.Errorf("%s, %s: names %d files, want %d\n%s", name, format, got, c.unread, out)
			}
		}
	}
}

func TestScanEmptyRepo(t *testing.T) {
	out, code := capture(t, t.TempDir())
	if code != 0 || !strings.Contains(out, "No AI agents found") {
		t.Fatalf("%d %s", code, out)
	}
}
