// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package main

import (
	"bufio"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestExecHelper is not a test: TestExecSignals runs the test binary with
// KRYPTCODE_EXEC_HELPER set, and this then behaves as `kryptcode exec`.
func TestExecHelper(t *testing.T) {
	cfg := os.Getenv("KRYPTCODE_EXEC_HELPER")
	if cfg == "" {
		t.Skip("helper process only")
	}
	script := `trap 'echo got-int; exit 4' INT; trap 'echo got-term; exit 3' TERM; echo ready; while :; do sleep 0.05; done`
	os.Exit(runMain("exec", []string{"--config", cfg, "--agent", "a", "--", "sh", "-c", script}))
}

// The agent must get Ctrl-C (sent to the whole process group, as a terminal
// does) and a SIGTERM sent to exec alone, and exec must exit with the
// agent's code.
func TestExecSignals(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "kryptcode.yaml")
	if err := os.WriteFile(cfg, []byte("agents:\n  - name: a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), []byte("not used"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		group bool
		sig   syscall.Signal
		out   string
		code  int
	}{
		{"ctrl-c", true, syscall.SIGINT, "got-int", 4},
		{"sigterm", false, syscall.SIGTERM, "got-term", 3},
	} {
		t.Run(c.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestExecHelper$")
			cmd.Env = append(os.Environ(), "KRYPTCODE_EXEC_HELPER="+cfg)
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			lines := bufio.NewScanner(out)
			if !lines.Scan() || lines.Text() != "ready" {
				t.Fatalf("agent did not start: %q", lines.Text())
			}
			pid := cmd.Process.Pid
			if c.group {
				pid = -pid
			}
			if err := syscall.Kill(pid, c.sig); err != nil {
				t.Fatal(err)
			}
			got := make(chan string, 1)
			go func() {
				var all []string
				for lines.Scan() {
					all = append(all, lines.Text())
				}
				got <- strings.Join(all, "\n")
			}()
			select {
			case s := <-got:
				if !strings.Contains(s, c.out) {
					t.Fatalf("agent printed %q, want %q", s, c.out)
				}
			case <-time.After(5 * time.Second):
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				t.Fatal("the agent did not get the signal")
			}
			err = cmd.Wait()
			var ee *exec.ExitError
			if !errors.As(err, &ee) || ee.ExitCode() != c.code {
				t.Fatalf("exec exit: %v, want code %d", err, c.code)
			}
		})
	}
}
