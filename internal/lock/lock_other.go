// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build !darwin && (!linux || (!amd64 && !arm64))

package lock

import (
	"fmt"
	"os/exec"
	"runtime"
)

// ShowsEnvironments says whether the system shows the environment of every
// program of the user to an agent inside the lock.
const ShowsEnvironments = false

// Exposed finds nothing: only macOS needs it.
func Exposed(func(text string) string) error { return nil }

// WipeEnv does nothing: only macOS needs it.
func WipeEnv(func(name string) bool) {}

// OwnLoopback says whether the agent gets a loopback network of its own.
const OwnLoopback = false

// Lock is an agent to be started inside the lock.
type Lock struct {
	// Cmd is the process to start with Start and wait for as usual. Set its
	// Stdin, Stdout and Stderr first. It exits with the agent's exit code.
	Cmd *exec.Cmd
}

// New fails: there is no lock for this system yet.
func New(Options) (*Lock, error) {
	return nil, fmt.Errorf("the lock needs macOS, or Linux on amd64 or arm64, and this is %s on %s. Without --lock, exec works as before; docs/HARDENING.md shows a container setup", runtime.GOOS, runtime.GOARCH)
}

// Start is never reached, as New fails.
func (l *Lock) Start() error { return l.Cmd.Start() }

// Close does nothing.
func (l *Lock) Close() {}

// Stage reports that args are not one of the lock's own steps.
func Stage([]string) (code int, ok bool) { return 0, false }

// Inside reports whether this process runs inside the lock.
func Inside() bool { return false }

// CheckPlace finds nothing: only Linux with AppArmor needs it.
func CheckPlace() error { return nil }

// WithoutPathPermission calls start: only Linux with AppArmor needs more.
func WithoutPathPermission(start func() error, _ func(error)) error { return start() }
