// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package lock

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

// runInit is process 1 while the agent runs. It holds nothing that the agent
// does not have, and when it ends, the kernel ends all that still runs here.
func runInit(path string, argv []string) int {
	if os.Getpid() != 1 {
		fmt.Fprintln(os.Stderr, "kryptcode: this step is only for kryptcode exec --lock")
		return 1
	}
	// Keeps the agent, which runs as the same user, from tracing this
	// process or reading its memory.
	if err := prctl(prSetDumpable, 0, 0); err != nil {
		fmt.Fprintln(os.Stderr, "kryptcode:", err)
		return 1
	}
	syscall.CloseOnExec(ctlFD)
	go func() {
		// Nothing comes; the read ends when exec outside is gone, even if it
		// was killed.
		_, _ = os.NewFile(ctlFD, "lock").Read(make([]byte, 1))
		os.Exit(1)
	}()
	// Ctrl-C and Ctrl-\ reach the agent from the terminal; exec passes the
	// others on to here.
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP)
	agent, err := syscall.ForkExec(path, argv, &syscall.ProcAttr{Env: os.Environ(), Files: []uintptr{0, 1, 2}}) //nolint:gosec // starting the user's agent is what this is for
	if err != nil {
		fmt.Fprintf(os.Stderr, "kryptcode: cannot start %s inside the lock: %v\n", path, err)
		return 1
	}
	go func() {
		for sig := range sigs {
			if s, ok := sig.(syscall.Signal); ok && s != syscall.SIGINT && s != syscall.SIGQUIT {
				_ = syscall.Kill(agent, s) // it may already be gone
			}
		}
	}()
	for {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, 0, nil)
		switch {
		case errors.Is(err, syscall.EINTR):
		case err != nil:
			fmt.Fprintln(os.Stderr, "kryptcode: lost the agent:", err)
			return 1
		case pid == agent && ws.Exited():
			return ws.ExitStatus()
		case pid == agent && ws.Signaled():
			return 255 // as exec without the lock
		}
	}
}
