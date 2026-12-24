// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package lock

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// How it works. macOS has a sandbox in its kernel, the one that apps from
// the App Store run in. sandbox-exec, a part of macOS, puts a program and
// everything it starts into it for good, under the profile it is given
// (profile_darwin.go). It starts this same program again, which first
// checks from the inside that the sandbox holds (check), and only then
// becomes the agent. So a macOS version where the sandbox works differently
// stops the start and does not weaken the lock.

// OwnLoopback says whether the agent gets a loopback network of its own.
// Here it shares this machine's.
const OwnLoopback = false

const (
	sandboxExec = "/usr/bin/sandbox-exec"
	stageCheck  = "kryptcode-lock-check"
	ctlFD       = 3
	ready       = "ready"
)

// Lock is an agent to be started inside the lock.
type Lock struct {
	// Cmd is the process to start with Start and wait for as usual. Set its
	// Stdin, Stdout and Stderr first. It exits with the agent's exit code.
	Cmd *exec.Cmd

	check checkPlan
}

// checkPlan lists what must fail inside, though it works outside.
type checkPlan struct {
	Files   []string `json:"files"` // private to KryptCode
	TCP     string   `json:"tcp"`   // a server of this process
	Unix    string   `json:"unix"`  // the same with a Unix socket
	Pid     int      `json:"pid"`   // this process
	Gateway string   `json:"gateway"`
	Program string   `json:"program"`
	Argv    []string `json:"argv"`
}

// New checks that the lock can be put in place here and prepares it.
func New(o Options) (*Lock, error) {
	if os.Geteuid() == 0 {
		return nil, errors.New("the lock does not work for root, who could undo it. Run kryptcode exec as an ordinary user")
	}
	if _, err := os.Stat(sandboxExec); err != nil {
		return nil, fmt.Errorf("the lock needs macOS's own sandbox-exec: %w", err)
	}
	if err := noFolders(); err != nil {
		return nil, err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	host, port, err := net.SplitHostPort(o.Gateway)
	if err != nil {
		return nil, err
	}
	if host != "127.0.0.1" && host != "::1" && host != "localhost" {
		return nil, fmt.Errorf("on macOS the lock needs a gateway on this machine's loopback address, and the config has listen: %s. Use 127.0.0.1:%s", o.Gateway, port)
	}
	p, err := makeProfile(&o, cwd)
	if err != nil {
		return nil, err
	}
	if p.gateway, err = strconv.Atoi(port); err != nil {
		return nil, err
	}
	for _, port := range o.LocalPorts {
		if port < 1 || port > 65535 {
			return nil, fmt.Errorf("%d is not a port", port)
		}
		if port != p.gateway { // which the agent must not take over
			p.ports = append(p.ports, port)
		}
	}
	program, err := exec.LookPath(o.Argv[0])
	if err != nil {
		return nil, err
	}
	if program, err = filepath.Abs(program); err != nil {
		return nil, err
	}
	if p.gone(program) {
		return nil, fmt.Errorf("%s is in a folder that the lock hides. Install it somewhere else, for example in ~/.local/bin", program)
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if o.Reveals != nil {
		if err := Exposed(o.Reveals); err != nil {
			return nil, err
		}
	}
	l := &Lock{check: checkPlan{Pid: os.Getpid(), Gateway: o.Gateway, Program: program, Argv: o.Argv}}
	l.check.Files = slices.Concat(o.Private, []string{o.Dir})
	l.Cmd = exec.CommandContext(context.Background(), sandboxExec, append(p.args(), self, stageCheck)...) //nolint:gosec // starting the user's agent is what this is for
	l.Cmd.Env = append(slices.Clone(o.Env), EnvVar+"=1")
	return l, nil
}

// Start starts Cmd and returns once the lock is in place. On an error, no
// agent was started.
func (l *Lock) Start() error {
	tmp, err := os.MkdirTemp("", "kc-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for _, a := range []struct {
		network, addr string
		to            *string
	}{{"tcp", "127.0.0.1:0", &l.check.TCP}, {"unix", filepath.Join(tmp, "s"), &l.check.Unix}} {
		ln, err := new(net.ListenConfig).Listen(context.Background(), a.network, a.addr)
		if err != nil {
			return err
		}
		defer ln.Close() //nolint:gocritic // both stay open until the check is done
		*a.to = ln.Addr().String()
	}
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return err
	}
	syscall.CloseOnExec(pair[0])
	syscall.CloseOnExec(pair[1])
	theirs := os.NewFile(uintptr(pair[1]), "lock check")
	conn := os.NewFile(uintptr(pair[0]), "lock")
	defer conn.Close()
	l.Cmd.ExtraFiles = []*os.File{theirs} // becomes ctlFD
	err = l.Cmd.Start()
	_ = theirs.Close()
	if err != nil {
		return fmt.Errorf("cannot put the lock in place: %w", err)
	}
	fail := func(err error) error {
		_ = l.Cmd.Process.Kill()
		_ = l.Cmd.Wait()
		return fmt.Errorf("cannot put the lock in place: %w", err)
	}
	b, err := json.Marshal(l.check)
	if err != nil {
		return fail(err)
	}
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return fail(errStopped)
	}
	msg, _ := bufio.NewReader(conn).ReadString('\n') // an incomplete line is not ready
	switch msg = strings.TrimSpace(msg); msg {
	case ready:
	case "":
		return fail(errStopped)
	default:
		return fail(errors.New(msg))
	}
	if _, err := conn.WriteString("go\n"); err != nil {
		return fail(errStopped)
	}
	return nil
}

var errStopped = errors.New("macOS's sandbox-exec stopped. It cannot run inside another sandbox, such as the one an agent runs commands in")

// Close does nothing: the lock leaves nothing behind.
func (l *Lock) Close() {}

// Stage runs the lock's own step if args ask for it.
func Stage(args []string) (code int, ok bool) {
	if len(args) != 2 || args[1] != stageCheck {
		return 0, false
	}
	conn := os.NewFile(ctlFD, "lock check")
	r := bufio.NewReader(conn)
	line, err := r.ReadBytes('\n')
	var c checkPlan
	if err != nil || json.Unmarshal(line, &c) != nil {
		fmt.Fprintln(os.Stderr, "kryptcode: this is a step of exec --lock, and does nothing by itself")
		return 1, true
	}
	if err := c.run(); err != nil {
		_, _ = fmt.Fprintln(conn, err)
		return 1, true
	}
	if _, err := fmt.Fprintln(conn, ready); err != nil {
		return 1, true
	}
	if s, err := r.ReadString('\n'); err != nil || s != "go\n" {
		return 1, true // exec is gone
	}
	err = syscall.Exec(c.Program, c.Argv, os.Environ()) //nolint:gosec // the user's agent
	fmt.Fprintf(os.Stderr, "kryptcode: %s: %v\n", c.Program, err)
	return 1, true
}

// run tries the ways out that matter most. One that works means that this
// macOS does not enforce the profile.
func (c *checkPlan) run() error {
	broken := func(what string) error {
		return fmt.Errorf("this version of macOS does not enforce the lock: %s", what)
	}
	for _, f := range c.Files {
		if h, err := os.Open(f); err == nil {
			_ = h.Close()
			return broken(f + " can be read")
		}
	}
	for network, addr := range map[string]string{"tcp": c.TCP, "unix": c.Unix} {
		if conn, err := net.DialTimeout(network, addr, time.Second); !errors.Is(err, syscall.EPERM) { //nolint:noctx // has a timeout
			if err == nil {
				_ = conn.Close()
			}
			return broken("other programs can be reached")
		}
	}
	if syscall.Kill(c.Pid, 0) == nil {
		return broken("other processes can be signaled")
	}
	conn, err := net.DialTimeout("tcp", c.Gateway, time.Second) //nolint:noctx // has a timeout
	if errors.Is(err, syscall.EPERM) {
		return errors.New("the sandbox keeps the agent from KryptCode's gateway too")
	}
	if err == nil {
		_ = conn.Close()
	}
	// Nothing that was open when exec was called may lead outside.
	fds, err := os.ReadDir("/dev/fd")
	if err != nil {
		return err
	}
	for _, e := range fds {
		if fd, err := strconv.Atoi(e.Name()); err == nil && fd > 2 {
			syscall.CloseOnExec(fd)
		}
	}
	return nil
}

// Inside reports whether this process runs inside the lock: it was told so,
// and it cannot open a port, not even on loopback.
func Inside() bool {
	if os.Getenv(EnvVar) != "1" {
		return false
	}
	c, err := new(net.ListenConfig).ListenPacket(context.Background(), "udp4", "127.0.0.1:0")
	if err == nil {
		_ = c.Close()
	}
	return errors.Is(err, syscall.EPERM)
}

// CheckPlace finds nothing: only Linux with AppArmor needs it.
func CheckPlace() error { return nil }

// WithoutPathPermission calls start: only Linux with AppArmor needs more.
func WithoutPathPermission(start func() error, _ func(error)) error { return start() }
