// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package lock

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// How it works. The process that Start starts is this same program, in new
// user, mount, network, process and IPC namespaces, where it is process 1:
//
//  1. As the setup step (setup_linux.go) it holds capabilities, but only over
//     its own namespaces. It hides folders by mounting empty ones over them,
//     and opens a listener on 127.0.0.1 inside. It hands the listener out to
//     this process, gives up its capabilities for good, and becomes:
//  2. the init step (init_linux.go), which starts the agent, passes signals on
//     and collects finished processes. When it ends, for whatever reason,
//     the kernel ends every process inside the lock.
//
// The new network namespace has no way out at all. This process, outside,
// takes the connections made to the listener and joins each to the gateway.

// ShowsEnvironments says whether the system shows the environment of every
// program of the user to an agent inside the lock.
const ShowsEnvironments = false

// Exposed finds nothing: only macOS needs it.
func Exposed(func(text string) string) error { return nil }

// WipeEnv does nothing: only macOS needs it.
func WipeEnv(func(name string) bool) {}

// OwnLoopback says whether the agent gets a loopback network of its own.
const OwnLoopback = true

// Lock is an agent to be started inside the lock.
type Lock struct {
	// Cmd is the process to start with Start and wait for as usual. Set its
	// Stdin, Stdout and Stderr first. It exits with the agent's exit code.
	Cmd *exec.Cmd

	plan    *plan
	targets []string // where the connections to each port go
	conn    *os.File // this side of the socket pair, open while the agent may run
	scratch string
}

// ctlFD is the descriptor of the setup step's side of the socket pair.
const ctlFD = 3

// New checks that the lock can be put in place here and prepares it.
func New(o Options) (*Lock, error) {
	if os.Geteuid() == 0 {
		return nil, errors.New("the lock does not work for root, who could undo it. Run kryptcode exec as an ordinary user")
	}
	var uts syscall.Utsname
	if err := syscall.Uname(&uts); err != nil {
		return nil, err
	}
	release := ""
	for _, c := range uts.Release {
		if c == 0 {
			break
		}
		release += string(rune(byte(c))) //nolint:gosec // a character; signed on some architectures
	}
	if !kernelAtLeast(release, 5, 12) {
		return nil, fmt.Errorf("the lock needs Linux 5.12 or later, and this is %s", release)
	}
	if err := noFolders(); err != nil {
		return nil, err
	}
	if err := noDatagrams(); err != nil {
		return nil, err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	_, port, err := net.SplitHostPort(o.Gateway)
	if err != nil {
		return nil, err
	}
	gatewayPort, err := strconv.Atoi(port)
	if err != nil {
		return nil, err
	}
	l := &Lock{}
	if l.scratch, err = os.MkdirTemp("/tmp", fmt.Sprintf("kryptcode-lock-%d-", os.Getpid())); err != nil {
		return nil, err
	}
	fail := func(err error) (*Lock, error) {
		l.Close()
		return nil, err
	}
	if l.plan, err = makePlan(&o, cwd, l.scratch); err != nil {
		return fail(err)
	}
	l.plan.Ports = []int{gatewayPort}
	l.targets = []string{o.Gateway}
	for _, p := range o.LocalPorts {
		if p < 1 || p > 65535 {
			return fail(fmt.Errorf("%d is not a port", p))
		}
		if p == gatewayPort {
			continue
		}
		l.plan.Ports = append(l.plan.Ports, p)
		l.targets = append(l.targets, net.JoinHostPort("localhost", strconv.Itoa(p)))
	}
	path, err := l.plan.program(o.Argv[0])
	if err != nil {
		return fail(err)
	}
	l.Cmd = exec.CommandContext(context.Background(), "/proc/self/exe", append([]string{path}, o.Argv...)...) //nolint:gosec // starting the user's agent is what this is for
	l.Cmd.Args[0] = stageSetup
	l.Cmd.Env = append(l.plan.visibleEnv(o.Env), EnvVar+"=1")
	uid, gid := os.Getuid(), os.Getgid()
	l.Cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWNET | syscall.CLONE_NEWPID | syscall.CLONE_NEWIPC,
		UidMappings: []syscall.SysProcIDMap{{ContainerID: uid, HostID: uid, Size: 1}},
		GidMappings: []syscall.SysProcIDMap{{ContainerID: gid, HostID: gid, Size: 1}},
		AmbientCaps: []uintptr{capSysAdmin, capNetAdmin, capNetBindService, capSetpcap, capSysPtrace, capSysChroot},
	}
	return l, nil
}

// Start starts Cmd and returns once the lock is in place. On an error, no
// agent was started.
func (l *Lock) Start() error {
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	theirs := os.NewFile(uintptr(pair[1]), "lock setup")
	l.conn = os.NewFile(uintptr(pair[0]), "lock")
	l.Cmd.ExtraFiles = []*os.File{theirs} // becomes ctlFD
	err = l.Cmd.Start()
	_ = theirs.Close()
	if err != nil {
		return fmt.Errorf("cannot put the lock in place: %w%s", err, hint())
	}
	files, err := l.handshake()
	if err != nil {
		_ = l.Cmd.Process.Kill()
		_ = l.Cmd.Wait()
		return fmt.Errorf("cannot put the lock in place: %w%s", err, hint())
	}
	// Two listeners for each port, for IPv4 and IPv6, or one.
	per := len(files) / len(l.targets)
	for i, f := range files {
		ln, err := net.FileListener(f)
		_ = f.Close()
		if err != nil {
			_ = l.Cmd.Process.Kill()
			_ = l.Cmd.Wait()
			return err
		}
		go relay(ln, l.targets[i/per])
	}
	_, err = l.conn.WriteString("go\n")
	if err == nil {
		err = l.lastStep()
	}
	if err != nil {
		_ = l.Cmd.Process.Kill()
		_ = l.Cmd.Wait()
		return fmt.Errorf("cannot put the lock in place: %w%s", err, hint())
	}
	return nil
}

// lastStep waits until process 1 answers for the agent's connections and has
// tried that it does.
func (l *Lock) lastStep() error {
	b := make([]byte, 4096)
	n, err := l.conn.Read(b)
	if msg := string(b[:n]); msg != "" && msg != ready {
		return errors.New(msg)
	} else if msg == "" {
		return fmt.Errorf("the last step stopped (%w)", err)
	}
	return nil
}

// handshake sends the plan and waits for the listeners.
func (l *Lock) handshake() ([]*os.File, error) {
	b, err := json.Marshal(l.plan)
	if err != nil {
		return nil, err
	}
	if _, err := l.conn.Write(append(b, '\n')); err != nil {
		return nil, err
	}
	buf, oob := make([]byte, 4096), make([]byte, 4096)
	var n, oobn int
	raw, err := l.conn.SyscallConn()
	if err != nil {
		return nil, err
	}
	var rerr error
	if err := raw.Read(func(fd uintptr) bool {
		n, oobn, _, _, rerr = syscall.Recvmsg(int(fd), buf, oob, syscall.MSG_CMSG_CLOEXEC)
		return !errors.Is(rerr, syscall.EAGAIN) && !errors.Is(rerr, syscall.EINTR)
	}); err != nil {
		return nil, err
	}
	if rerr != nil {
		return nil, rerr
	}
	if msg := string(buf[:n]); msg != ready {
		if msg == "" {
			msg = "the setup step stopped"
		}
		return nil, errors.New(msg)
	}
	msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return nil, err
	}
	var files []*os.File
	for _, m := range msgs {
		fds, err := syscall.ParseUnixRights(&m)
		if err != nil {
			return nil, err
		}
		for _, fd := range fds {
			files = append(files, os.NewFile(uintptr(fd), "listener"))
		}
	}
	if len(files) == 0 || len(files)%len(l.targets) != 0 {
		return nil, errors.New("the setup step sent no listener")
	}
	return files, nil
}

// Close ends whatever may still run inside the lock and removes its
// temporary files. Call it after Cmd has ended.
func (l *Lock) Close() {
	if l.conn != nil {
		_ = l.conn.Close()
	}
	if l.scratch == "" {
		return
	}
	if os.RemoveAll(l.scratch) != nil {
		// Folders without write permission, as Go's module cache has.
		_ = filepath.WalkDir(l.scratch, func(path string, e fs.DirEntry, _ error) error {
			if e != nil && e.IsDir() {
				_ = os.Chmod(path, 0o700) //nolint:gosec // a folder to be removed
			}
			return nil
		})
		_ = os.RemoveAll(l.scratch)
	}
}

// relay joins every connection made to ln with one to target.
func relay(ln net.Listener, target string) {
	for {
		in, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer in.Close()
			out, err := dial(target)
			if err != nil {
				// Reset it, so that it looks like a port nobody listens on.
				if t, ok := in.(*net.TCPConn); ok {
					_ = t.SetLinger(0)
				}
				return
			}
			defer out.Close()
			done := make(chan struct{}, 2)
			pass := func(dst, src net.Conn) {
				_, _ = io.Copy(dst, src)
				if t, ok := dst.(*net.TCPConn); ok {
					_ = t.CloseWrite()
				}
				done <- struct{}{}
			}
			go pass(out, in)
			go pass(in, out)
			<-done
			<-done
		}()
	}
}

// dial connects to target. The name localhost means the loopback addresses,
// whatever this system's hosts file says, and even if it has none.
func dial(target string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	hosts := []string{host}
	if host == "localhost" {
		hosts = []string{"127.0.0.1", "::1"}
	}
	var conn net.Conn
	for _, h := range hosts {
		if conn, err = new(net.Dialer).DialContext(context.Background(), "tcp", net.JoinHostPort(h, port)); err == nil {
			return conn, nil
		}
	}
	return nil, err
}

// noDatagrams returns an error if a standard stream is a Unix datagram
// socket. The agent cannot make one (see filter), and could send to programs
// outside with one that it is given.
func noDatagrams() error {
	for fd := range 3 {
		domain, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, soDomain)
		if err != nil || domain != syscall.AF_UNIX {
			continue
		}
		if kind, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE); err != nil || kind == syscall.SOCK_DGRAM {
			return fmt.Errorf("standard stream %d is a Unix datagram socket, with which the agent could send to programs outside the lock", fd)
		}
	}
	return nil
}

// hint says why this system may refuse the lock, if it can tell.
func hint() string {
	sysctl := func(name string) string {
		b, _ := os.ReadFile("/proc/sys/" + name) // missing on systems without it
		return strings.TrimSpace(string(b))
	}
	switch {
	case sysctl("kernel/apparmor_restrict_unprivileged_userns") == "1":
		return ". This system lets only programs with an AppArmor profile create user namespaces. Add one for kryptcode, once: https://kryptcode.com/docs/hardening#ubuntu"
	case sysctl("kernel/unprivileged_userns_clone") == "0":
		return ". This system does not let ordinary users create user namespaces (kernel.unprivileged_userns_clone is 0)"
	case sysctl("user/max_user_namespaces") == "0":
		return ". This system does not allow user namespaces (user.max_user_namespaces is 0)"
	}
	for _, f := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(f); err == nil {
			return ". This looks like a container, and most do not allow a lock inside. Use the container setup instead: https://kryptcode.com/docs/hardening"
		}
	}
	return ""
}

// Inside reports whether this process runs inside the lock: it was told so,
// and it has no network but its own loopback.
func Inside() bool {
	if os.Getenv(EnvVar) != "1" {
		return false
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return false
	}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback == 0 {
			return false
		}
	}
	return true
}
