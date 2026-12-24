// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Whatever is in a prompt, the agent gets it unchanged or is not started, and
// no part of it runs. The test binary stands in for node and the agent: with
// KRYPTCODE_TEST_ARGS set, TestMain writes its arguments there.
func TestBatchFilePassesArguments(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "my tools & 100% ^é")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	self, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		"node.exe": self, "agent.exe": self, "agent.js": nil,
		"npm-node.cmd": []byte(strings.ReplaceAll(shimHead+shimProg+shimEnd+strings.Replace(shimRun, "sub/", "", 1), "\n", "\r\n")),
		"npm-exe.cmd":  []byte(strings.ReplaceAll(shimHead+`"%dp0%\agent.exe"   %*`+"\n", "\n", "\r\n")),
		"plain.bat":    []byte("@\"%~dp0agent.exe\" %*\r\n"),
		"block.cmd":    []byte("@if exist \"%~dp0agent.exe\" (\r\n  \"%~dp0agent.exe\" %*\r\n) else (\r\n  echo no\r\n)\r\n"), // pnpm's look like this
	} {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	mark := filepath.Join(dir, "ran")
	out := filepath.Join(t.TempDir(), "args")
	t.Setenv("KRYPTCODE_TEST_ARGS", out)
	t.Setenv("SOMEVAR", "expanded")
	t.Setenv("GORACE", "atexit_sleep_ms=0") // or each start takes a second with -race
	cases := [][]string{
		{},
		{"plain"},
		{""},
		{"a", "", "b"},
		{"two words", "last"},
		{`say "hi" to them`, "last"},
		{"a&b"},
		{"x&copy nul " + mark},
		{"x & copy nul \"" + mark + "\""},
		{`" & copy nul "` + mark + `" & "`},
		{`"&copy nul "` + mark + `"&"`, `"`},
		{`\" & copy nul "` + mark + `" & rem \"`},
		{`x" --another-option "`},
		{`""`, `"`, `"""`, `\"`, `\\"`, `a\\`, `\`},
		{"%SOMEVAR%", "100%", "%", "%%SOMEVAR%%", "a%SOMEVAR%b c", "%SOMEVAR:~0,3%", "%*", "%1", "%~dp0", "%cd%", "%cd:~,%"},
		{"!SOMEVAR!", "^", "^^", "a^b", "a ^& b"},
		{"p|q", "<x>", "a>b", ">>" + mark, "(a)", "a)", "a;b,c=d", "@echo", "&", "&&", "||"},
		{"Zoë Müller 日本 🙂", "tab\there"},
		{"--flag=value with space", "-p", `C:\dir with space\`, `C:\dir\`, "/c", "/?"},
		{"{\"a\": [\"b & c\", \"%SOMEVAR%\"]}"},
		{"line one\nline two\r\n\r\nline four", "last"},
		{strings.Repeat("long ", 3000), "last"},
	}
	const letters = "\"%^&|<>()!\\ ab;,=`'\té"
	r := rand.New(rand.NewPCG(1, 2))
	for range 80 {
		var args []string
		for range 1 + r.IntN(3) {
			var b strings.Builder
			for range r.IntN(12) {
				all := []rune(letters)
				b.WriteRune(all[r.IntN(len(all))])
			}
			args = append(args, b.String())
		}
		cases = append(cases, args)
	}
	for _, c := range []struct {
		shim    string
		refuses bool // some of the cases
	}{{"npm-node.cmd", false}, {"npm-exe.cmd", false}, {"plain.bat", true}, {"block.cmd", true}} {
		t.Run(c.shim, func(t *testing.T) {
			passed, refused := 0, 0
			for _, args := range cases {
				_ = os.Remove(out)
				cmd, err := agentCommand(context.Background(), filepath.Join(dir, c.shim), args...)
				if err != nil {
					all := strings.Join(args, "")
					refused++
					if !c.refuses || !strings.ContainsAny(all, "\"\n") && len(all) < 8000 {
						t.Errorf("%.300q: %v", args, err)
					}
					continue
				}
				passed++
				said, err := cmd.CombinedOutput()
				b, _ := os.ReadFile(out)
				if c.shim == "npm-node.cmd" {
					args = append([]string{filepath.Join(dir, "agent.js")}, args...)
				}
				want, _ := json.Marshal(append([]string{}, args...))
				if err != nil || !bytes.Equal(b, want) {
					t.Errorf("%v\n sent %.300s\n  got %.300s\n said %s", err, want, b, said)
				}
				if fileExists(mark) {
					t.Fatalf("a part of %q ran as a command", args)
				}
			}
			t.Logf("%d passed on, %d refused", passed, refused)
		})
	}
}

func TestBatchFileExitCodeAndErrors(t *testing.T) {
	dir := t.TempDir()
	shim := filepath.Join(dir, "agent.cmd")
	if err := os.WriteFile(shim, []byte("@exit /b 42\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+";"+os.Getenv("PATH"))
	cmd, err := agentCommand(context.Background(), "agent", "a b")
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Run(); cmd.ProcessState.ExitCode() != 42 {
		t.Errorf("got %v", err)
	}
	if _, err := agentCommand(context.Background(), "agent", "two\nlines"); err == nil || !strings.Contains(err.Error(), "agent.cmd is a batch file") {
		t.Errorf("got %v", err)
	}
	cmd, err = agentCommand(context.Background(), "no-such-agent", "a")
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Run(); !strings.Contains(err.Error(), exec.ErrNotFound.Error()) {
		t.Errorf("got %v", err)
	}
}
