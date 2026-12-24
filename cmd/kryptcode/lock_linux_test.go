// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package main

import (
	"errors"
	"fmt"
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

// needLock skips a test where this system cannot have the lock at all, and
// fails it if KRYPTCODE_TEST_LOCK=require says that it should.
func needLock(t *testing.T) {
	t.Helper()
	why := ""
	var major, minor int
	rel, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	fmt.Sscanf(string(rel), "%d.%d", &major, &minor)
	switch {
	case os.Geteuid() == 0:
		why = "the lock does not work for root; run the tests as an ordinary user"
	case major < 5 || major == 5 && minor < 12:
		why = "the lock needs Linux 5.12, and this is " + strings.TrimSpace(string(rel))
	default:
		cmd := exec.Command("/bin/true")
		uid := os.Getuid()
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags: syscall.CLONE_NEWUSER,
			// Ubuntu allows the user namespace, but nothing in it that needs a
			// capability. This makes a mount in there.
			Unshareflags: syscall.CLONE_NEWNS,
			UidMappings:  []syscall.SysProcIDMap{{ContainerID: uid, HostID: uid, Size: 1}},
			AmbientCaps:  []uintptr{21},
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

// labHome is a home folder on a path short enough for Unix sockets.
func labHome(t *testing.T) string {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return home
}

func abstractSockets() []string { return []string{"@kctest-" + strconv.Itoa(os.Getpid())} }

// dependsOnSystem are ways out that need not work without the lock.
var dependsOnSystem = map[string]bool{"io_uring": true, "vsock": true}

// probeSystem tries the ways out that only Linux has.
func probeSystem(tg probeTargets, try func(string, func() error)) {
	for _, f := range tg.Files {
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
	try("environment of a process outside", func() error {
		all, _ := filepath.Glob("/proc/[0-9]*/environ")
		for _, f := range all {
			if holdsSecret(f) == nil {
				return nil
			}
		}
		return errors.New("no process has it")
	})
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
}

// Folders that programs outside share are the agent's own here.
var systemRefusals = []lockRefusal{
	{"datagram socket as standard input", func(t *testing.T, _ *lockLab, cmd *exec.Cmd) {
		p, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		f, other := os.NewFile(uintptr(p[0]), "a"), os.NewFile(uintptr(p[1]), "b")
		t.Cleanup(func() { f.Close(); other.Close() })
		cmd.Stdin = f
	}, "is a Unix datagram socket"},
	{"working above it is fine, in /tmp itself is not", func(_ *testing.T, _ *lockLab, cmd *exec.Cmd) {
		cmd.Dir = "/tmp"
	}, "replaced by an empty folder"},
	{"program in /tmp", func(t *testing.T, _ *lockLab, cmd *exec.Cmd) {
		f, err := os.CreateTemp("/tmp", "kctest-")
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString("#!/bin/sh\ntouch started\n")
		f.Chmod(0o755)
		f.Close()
		t.Cleanup(func() { os.Remove(f.Name()) })
		for i, a := range cmd.Args {
			if a == "sh" {
				cmd.Args = append(cmd.Args[:i:i], f.Name())
			}
		}
	}, "in a folder that the lock hides"},
}

// The agent itself has no way to change the mounts or to look into process 1,
// which set them up.
func TestLockLeavesNoPrivileges(t *testing.T) {
	l := newLockLab(t)
	out := l.sh(`grep -E '^(Cap|NoNewPrivs|Seccomp:)' /proc/self/status
umount -l ~/.kryptcode && echo "BAD umount"
cat /proc/1/environ >/dev/null && echo "BAD process 1"
ls /proc/1/root/ && echo "BAD root of process 1"
awk '$5 ~ "^/sys" && $6 !~ "^ro" {print "BAD writable " $5}' /proc/self/mountinfo
true`)
	for _, want := range []string{"CapPrm:\t0000000000000000", "CapEff:\t0000000000000000", "CapBnd:\t0000000000000000", "CapAmb:\t0000000000000000", "NoNewPrivs:\t1", "Seccomp:\t2"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q", want)
		}
	}
	if strings.Contains(out, "BAD") {
		t.Error("the agent could change something")
	}
	if t.Failed() {
		t.Log(out)
	}
}

// A user namespace of the agent's own must not let it take the lock apart.
func TestLockHoldsInNestedNamespaces(t *testing.T) {
	l := newLockLab(t)
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skip("no unshare")
	}
	out := l.sh(`unshare -Urmpf --mount-proc sh -c '
echo nested
umount -l ~/.kryptcode && echo "BAD umount"
mkdir -p /tmp/a /tmp/u /tmp/w
mount --bind ~ /tmp/a && echo "BAD bind without what covers it"
mount --rbind ~ /tmp/a && umount -l /tmp/a/.kryptcode && echo "BAD umount of a copy"
cat /tmp/a/.kryptcode/ca-key.pem && echo "BAD read"
umount -l /tmp/a
mount -t overlay o -o lowerdir=$HOME,upperdir=/tmp/u,workdir=/tmp/w /tmp/a && cat /tmp/a/.kryptcode/ca-key.pem && echo "BAD overlay"
umount -l /run && ls /run/* && echo "BAD run"
umount -l /tmp && echo "BAD tmp"
true' 2>&1; true`)
	if !strings.Contains(out, "nested") {
		t.Skipf("no nested namespaces here: %s", out)
	}
	if strings.Contains(out, "BAD") {
		t.Fatal(out)
	}
}

// Nothing the agent started may go on without the lock around it, however
// the session ends.
func TestLockEndsEverything(t *testing.T) {
	const detached = `(trap '' HUP TERM INT; setsid sh -c 'while :; do date +%N > beat; sleep 0.02; done' >/dev/null 2>&1 &) ; while [ ! -s beat ]; do sleep 0.01; done; echo ready; `
	for _, c := range []struct {
		name, then string
		end        func(cmd *exec.Cmd)
	}{
		{"the agent ends", "exit 0", func(*exec.Cmd) {}},
		{"exec is killed", "sleep 60", func(cmd *exec.Cmd) { cmd.Process.Kill() }},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newLockLab(t)
			cmd := l.locked("sh", "-c", detached+c.then)
			_, wait := l.start(cmd)
			c.end(cmd)
			wait()
			beat := func() string { b, _ := os.ReadFile(filepath.Join(l.proj, "beat")); return string(b) }
			time.Sleep(100 * time.Millisecond)
			first := beat()
			time.Sleep(200 * time.Millisecond)
			if beat() != first {
				t.Error("a process of the agent still runs")
			}
			if c.name == "exec is killed" { // which leaves its temporary files
				left := l.scratch()
				if len(left) == 0 {
					t.Error("the names of the lock's temporary folders have changed")
				}
				for _, d := range left {
					os.RemoveAll(d)
				}
			}
		})
	}
}

// A program outside may open its socket only after the agent has started.
// Where such sockets usually are, the agent must not reach them then either.
func TestLockHidesLaterSockets(t *testing.T) {
	l := newLockLab(t)
	dirs := []string{filepath.Join(l.home, ".docker", "run"), filepath.Join(l.home, ".config", "op"), filepath.Join(l.home, ".codex", "app-server-control")}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	tmp, err := os.MkdirTemp("/tmp", "kctest-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)
	dirs = append(dirs, tmp)
	cmd := l.locked(append([]string{"sh", "-c", `echo ready; while [ ! -e go ]; do sleep 0.01; done; for d; do ls -A "$d"; done; echo end`, "sh"}, dirs...)...)
	out, wait := l.start(cmd)
	for _, d := range dirs {
		ln, err := net.Listen("unix", filepath.Join(d, "late.sock"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
	}
	l.write("proj/go", "")
	for out.Scan() && out.Text() != "end" {
		t.Errorf("the agent sees %s", out.Text())
	}
	wait()
}
