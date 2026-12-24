// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package lock

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"syscall"
)

// initCaps are the capabilities process 1 keeps. They hold for the lock's own
// namespaces only: to look at the agent's programs and their folders
// (sockets_linux.go), and to start the agent with none.
const initCaps = 1<<capSysPtrace | 1<<capSysChroot | 1<<capNetAdmin | 1<<capSetpcap

// runInit is process 1 while the agent runs. When it ends, the kernel ends
// all that still runs here.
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
	ctl := os.NewFile(ctlFD, "lock")
	go func() {
		// Nothing comes; the read ends when exec outside is gone, even if it
		// was killed.
		_, _ = ctl.Read(make([]byte, 1))
		os.Exit(1)
	}()
	// Ctrl-C and Ctrl-\ reach the agent from the terminal; exec passes the
	// others on to here.
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP)
	agent, err := startAgent(ctl, path, argv)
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

// startAgent puts the filter on a thread of its own, reports to exec outside,
// and starts the agent from that thread. An error that exec has been told is
// not returned: it ends this process.
func startAgent(ctl *os.File, path string, argv []string) (pid int, err error) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread() // for good: the thread ends with this function
		if e := filtered(); e != nil {
			_, _ = ctl.WriteString(e.Error())
			os.Exit(1)
		}
		if _, err = ctl.WriteString(ready); err != nil {
			return
		}
		pid, err = syscall.ForkExec(path, argv, &syscall.ProcAttr{Env: os.Environ(), Files: []uintptr{0, 1, 2}}) //nolint:gosec // starting the user's agent is what this is for
	}()
	<-done
	return pid, err
}

// filtered takes everything from the calling thread that the agent must not
// have, and makes sure that the rest of this process answers for it.
func filtered() error {
	if err := dropPrivileges(0); err != nil {
		return err
	}
	listener, err := installFilter()
	if err != nil {
		return err
	}
	s, err := newSockets(listener)
	if err != nil {
		return err
	}
	go s.serve()
	return checkSockets(func(f func() error) error {
		res := make(chan error)
		go func() { res <- f() }()
		return <-res
	})
}
