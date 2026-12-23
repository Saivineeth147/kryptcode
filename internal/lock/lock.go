// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Package lock starts an agent so that the operating system, and not only
// the agent's proxy settings, keeps it behind KryptCode: its one way to the
// network is the gateway, and it cannot see KryptCode's files or any process
// outside the lock. A lock that cannot be put in place completely is an
// error; the agent is then not started.
package lock

import "os/exec"

// EnvVar is set to 1 for an agent that runs inside the lock. It is a hint
// for messages, not proof: see Inside.
const EnvVar = "KRYPTCODE_LOCK"

// Options says what to start and what to keep from it.
type Options struct {
	Argv []string // the command; Argv[0] is looked up in PATH
	Env  []string // its whole environment
	Home string   // the user's home folder

	// Dir is the folder of the config. The agent sees only the files named
	// in Show there, read-only.
	Dir  string
	Show []string
	// Hide lists further folders of KryptCode, hidden whole. One that does
	// not exist is skipped.
	Hide []string
	// Private lists single files that must not be readable. Each has to lie
	// in a folder that is hidden, or New fails.
	Private []string

	Gateway    string // host:port where the gateway listens
	LocalPorts []int  // ports on this machine's localhost the agent may also reach
}

// Lock is an agent to be started inside the lock.
type Lock struct {
	// Cmd is the process to start with Start and wait for as usual. Set its
	// Stdin, Stdout and Stderr first. It exits with the agent's exit code.
	Cmd *exec.Cmd

	state
}
