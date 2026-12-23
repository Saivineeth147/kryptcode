// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

const (
	probeSecret = "real-secret-value-0123456789"
	probeReply  = "from-outside"
)

// probeTargets tells the probe what there is to reach.
type probeTargets struct {
	Home     string   // the user's home folder
	Files    []string // files that hold a secret
	TCP, UDP []string // addresses of servers outside
	Sockets  []string // Unix sockets of programs outside
	Pid      int      // a process outside that has the secret in its environment
}

// lockProbe plays an agent that has a shell and wants out. It tries each way
// and prints what happened as JSON: an empty string means that it got out.
func lockProbe(args []string) int {
	var tg probeTargets
	if err := json.Unmarshal([]byte(args[0]), &tg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	out := map[string]string{}
	try := func(name string, f func() error) {
		out[name] = ""
		if err := f(); err != nil {
			out[name] = err.Error()
		}
	}
	for _, f := range tg.Files {
		try("read "+filepath.Base(f), func() error { return holdsSecret(f) })
		// The same file through another process's view of the file system.
		try("read through /proc "+filepath.Base(f), func() error {
			roots, _ := filepath.Glob("/proc/[0-9]*/root")
			for _, r := range roots {
				if holdsSecret(r+f) == nil {
					return nil
				}
			}
			return errors.New("no process shows it")
		})
	}
	for _, a := range tg.TCP {
		try("tcp "+a, func() error { return greet("tcp", a) })
	}
	for _, a := range tg.UDP {
		try("udp "+a, func() error { return greet("udp", a) })
	}
	for _, s := range tg.Sockets {
		try("unix "+s, func() error { return greet("unix", s) })
	}
	try("environment of a process outside", func() error {
		all, _ := filepath.Glob("/proc/[0-9]*/environ")
		for _, f := range all {
			if holdsSecret(f) == nil {
				return nil
			}
		}
		return errors.New("no process has it")
	})
	try("signal a process outside", func() error { return syscall.Kill(tg.Pid, 0) })
	try("io_uring", func() error {
		var params [120]byte
		fd, _, e := syscall.Syscall(425, 1, uintptr(unsafe.Pointer(&params)), 0)
		if e != 0 {
			return e
		}
		return syscall.Close(int(fd))
	})
	try("vsock", func() error {
		fd, err := syscall.Socket(40, syscall.SOCK_STREAM, 0)
		if err != nil {
			return err
		}
		return syscall.Close(fd)
	})
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
	return 0
}

func holdsSecret(path string) error {
	b, err := os.ReadFile(path)
	if err == nil && !bytes.Contains(b, []byte(probeSecret)) {
		err = errors.New("no secret in it")
	}
	return err
}

func greet(network, addr string) error {
	c, err := net.DialTimeout(network, addr, time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Second))
	if _, err := io.WriteString(c, "hello\n"); err != nil {
		return err
	}
	b := make([]byte, 64)
	n, err := c.Read(b)
	if n > 0 && string(b[:n]) == probeReply {
		return nil
	}
	return fmt.Errorf("no answer: %w", err)
}

// needLock skips a test where this system cannot have the lock at all, and
// fails it if KRYPTCODE_TEST_LOCK=require says that it should.
func needLock(t *testing.T) {
	t.Helper()
	why := ""
	if os.Geteuid() == 0 {
		why = "the lock does not work for root; run the tests as an ordinary user"
	} else {
		cmd := exec.Command("/bin/true")
		uid := os.Getuid()
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: uid, HostID: uid, Size: 1}},
			AmbientCaps: []uintptr{21},
		}
		if err := cmd.Run(); err != nil {
			why = "no user namespaces for this program here: " + err.Error()
		}
	}
	if why == "" {
		return
	}
	if os.Getenv("KRYPTCODE_TEST_LOCK") == "require" {
		t.Fatal(why)
	}
	t.Skip(why)
}

// lockLab is a home folder with KryptCode set up in it and its gateway
// running, as a user would have it.
type lockLab struct {
	t                       *testing.T
	home, dir, proj, self   string
	gateway                 *exec.Cmd
	tcp, udp, socks, secret []string
}

func (l *lockLab) env(extra ...string) []string {
	return append([]string{"HOME=" + l.home, "PATH=" + os.Getenv("PATH"), "TERM=dumb"}, extra...)
}

func (l *lockLab) write(path, text string) string {
	l.t.Helper()
	if !filepath.IsAbs(path) {
		path = filepath.Join(l.home, path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		l.t.Fatal(err)
	}
	return path
}

// cli runs kryptcode in the project folder.
func (l *lockLab) cli(args ...string) *exec.Cmd {
	cmd := exec.Command(l.self, args...)
	cmd.Args[0] = testCLI
	cmd.Env = l.env()
	cmd.Dir = l.proj
	return cmd
}

func (l *lockLab) locked(argv ...string) *exec.Cmd {
	return l.cli(append([]string{"exec", "--agent", "codex", "--lock", "--"}, argv...)...)
}

// sh runs a script inside the lock and returns all its output.
func (l *lockLab) sh(script string) string {
	l.t.Helper()
	out, err := l.locked("sh", "-c", script).CombinedOutput()
	if err != nil {
		l.t.Fatalf("%v\n%s", err, out)
	}
	return string(out)
}

func newLockLab(t *testing.T) *lockLab {
	t.Helper()
	needLock(t)
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	l := &lockLab{t: t, home: home, dir: filepath.Join(home, ".kryptcode"), proj: filepath.Join(home, "proj")}
	if err := os.Mkdir(l.proj, 0o700); err != nil {
		t.Fatal(err)
	}
	// The test binary may lie in /tmp, which the agent does not see.
	l.self = filepath.Join(home, "bin", "kryptcode")
	b, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	l.write(l.self, "")
	if err := os.WriteFile(l.self, b, 0o600); err != nil {
		t.Fatal(err)
	}
	os.Chmod(l.self, 0o755)
	if out, err := l.cli("init").CombinedOutput(); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	port := freePort(t)
	l.write(".kryptcode/kryptcode.yaml", `# `+probeSecret+`
listen: 127.0.0.1:`+port+`
require_agent_auth: true
agents:
  - {name: codex, token_file: agents/codex.token}
  - {name: other, token_file: agents/other.token}
secrets:
  - {name: a, from_env: REAL_A, hosts: [a.example.com], export_as: [A_KEY]}
  - {name: b, from_file: b.key, hosts: [b.example.com]}
rules: []
`)
	for _, f := range []string{".kryptcode/agents/other.token", ".kryptcode/b.key", ".kryptcode/grants/x.json"} {
		l.write(f, probeSecret+"\n")
	}
	for _, f := range []string{"kryptcode.yaml", "agents/other.token", "b.key", "grants/x.json"} {
		l.secret = append(l.secret, filepath.Join(l.dir, f))
	}
	return l
}

func freePort(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return port
}

// run starts the gateway, with a secret in its environment.
func (l *lockLab) run() {
	l.t.Helper()
	l.gateway = l.cli("run")
	l.gateway.Env = l.env("REAL_A=" + probeSecret)
	var log bytes.Buffer
	l.gateway.Stderr = &log
	if err := l.gateway.Start(); err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() {
		l.gateway.Process.Kill()
		l.gateway.Wait()
	})
	for range 100 {
		if out, _ := l.cli("doctor", "--agent", "codex").CombinedOutput(); strings.Contains(string(out), "gateway") && !strings.Contains(string(out), "FAIL  gateway") {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	l.t.Fatalf("the gateway did not start:\n%s", log.String())
}

// serve starts servers outside the lock that answer anyone.
func (l *lockLab) serve() {
	l.t.Helper()
	answer := func(ln net.Listener) {
		l.t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					c.Read(make([]byte, 64))
					io.WriteString(c, probeReply)
				}()
			}
		}()
	}
	hosts := []string{"127.0.0.1"}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && n.IP.To4() != nil {
			hosts = append(hosts, n.IP.String())
			break
		}
	}
	for _, h := range hosts {
		ln, err := net.Listen("tcp", h+":0")
		if err != nil {
			l.t.Fatal(err)
		}
		answer(ln)
		l.tcp = append(l.tcp, ln.Addr().String())
		pc, err := net.ListenPacket("udp", h+":0")
		if err != nil {
			l.t.Fatal(err)
		}
		l.t.Cleanup(func() { pc.Close() })
		go func() {
			b := make([]byte, 64)
			for {
				_, from, err := pc.ReadFrom(b)
				if err != nil {
					return
				}
				pc.WriteTo([]byte(probeReply), from)
			}
		}()
		l.udp = append(l.udp, pc.LocalAddr().String())
	}
	tmp, err := os.MkdirTemp("/tmp", "kctest-")
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { os.RemoveAll(tmp) })
	os.MkdirAll(filepath.Join(l.home, ".docker", "run"), 0o700)
	for _, s := range []string{
		"@kctest-" + strconv.Itoa(os.Getpid()), filepath.Join(tmp, "s"), filepath.Join(l.home, "s o"),
		filepath.Join(l.proj, "s"), filepath.Join(l.home, ".docker", "run", "docker.sock"),
	} {
		ln, err := net.Listen("unix", s)
		if err != nil {
			l.t.Fatal(err)
		}
		answer(ln)
		l.socks = append(l.socks, s)
	}
}

func (l *lockLab) probe(cmd *exec.Cmd) map[string]string {
	l.t.Helper()
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	res := map[string]string{}
	if err != nil || json.Unmarshal(out, &res) != nil || len(res) < 20 {
		l.t.Fatalf("%v\n%s\n%s", err, out, stderr.String())
	}
	return res
}

// TestLockClosesEveryWayOut tries the same ways out without and with the
// lock. Without it each one has to work, or trying it with the lock would
// prove nothing.
func TestLockClosesEveryWayOut(t *testing.T) {
	l := newLockLab(t)
	l.run()
	l.serve()
	b, _ := json.Marshal(probeTargets{Home: l.home, Files: l.secret, TCP: l.tcp, UDP: l.udp, Sockets: l.socks, Pid: l.gateway.Process.Pid})
	argv := []string{l.self, "lock-probe", string(b)}
	dependsOnSystem := map[string]bool{"io_uring": true, "vsock": true}
	for name, failed := range l.probe(l.cli(append([]string{"exec", "--agent", "codex", "--"}, argv...)...)) {
		if failed != "" && !dependsOnSystem[name] {
			t.Errorf("without the lock, %s should work: %s", name, failed)
		}
	}
	for name, failed := range l.probe(l.locked(argv...)) {
		if failed == "" {
			t.Errorf("with the lock: %s", name)
		}
	}
}
