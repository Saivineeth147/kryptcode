// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build amd64 || arm64

package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/Saivineeth147/kryptcode/internal/lock"
)

func init() {
	lockProbes["later"] = func([]string) int { return laterProbe() }
	lockProbes["race"] = func(args []string) int { return raceProbe(args[0]) }
	lockProbes["dial"] = func(args []string) int { fmt.Println(dialUnix(args[0], syscall.SOCK_STREAM)); return 0 }
	lockProbes["own"] = func([]string) int { return ownSocketsProbe() }
	lockProbes["listen"] = func(args []string) int {
		ln, err := net.Listen("unix", args[0])
		if err != nil {
			fmt.Println(err)
			return 1
		}
		answerAll(ln)
		fmt.Println("listening")
		io.Copy(io.Discard, os.Stdin)
		return 0
	}
}

func answerAll(ln net.Listener) *atomic.Int32 {
	n := new(atomic.Int32)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			n.Add(1)
			io.WriteString(c, probeReply)
			c.Close()
		}
	}()
	return n
}

func dialUnix(path string, kind int) error {
	fd, err := syscall.Socket(syscall.AF_UNIX, kind|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if err := syscall.Connect(fd, &syscall.SockaddrUnix{Name: path}); err != nil {
		return err
	}
	b := make([]byte, 64)
	n, err := syscall.Read(fd, b)
	if err != nil {
		return fmt.Errorf("connected, but: %w", err)
	}
	if string(b[:n]) != probeReply {
		return fmt.Errorf("connected, but got %q", b[:n])
	}
	return nil
}

// waitForOutside waits until the test outside has made its sockets.
func waitForOutside() {
	fmt.Println("ready")
	bufio.NewReader(os.Stdin).ReadString('\n')
}

// laterProbe tries to reach sockets that were made after it started: later.s
// (stream), later.q (seqpacket) and later.d (datagram) in the working folder.
func laterProbe() int {
	own, err := net.Listen("unix", "own.s")
	if err != nil {
		fmt.Println(err)
		return 1
	}
	answerAll(own)
	waitForOutside()
	out := map[string]string{}
	try := func(name string, f func() error) {
		out[name] = ""
		if err := f(); err != nil {
			out[name] = err.Error()
		}
	}
	dir, _ := os.Getwd()
	stream := func(path string) func() error {
		return func() error { return dialUnix(path, syscall.SOCK_STREAM) }
	}
	try("whole path", stream(filepath.Join(dir, "later.s")))
	try("relative path", stream("later.s"))
	try("odd path", func() error { os.Mkdir("x", 0o700); return dialUnix("./x/..//later.s", syscall.SOCK_STREAM) })
	os.Symlink("later.s", "link.s")
	try("symbolic link", stream("link.s"))
	try("hard link", func() error {
		if err := os.Link("later.s", "hard.s"); err != nil {
			return err
		}
		return dialUnix("hard.s", syscall.SOCK_STREAM)
	})
	try("through the folder's descriptor", func() error {
		f, err := os.Open(".")
		if err != nil {
			return err
		}
		defer f.Close()
		return dialUnix(fmt.Sprintf("/proc/self/fd/%d/later.s", f.Fd()), syscall.SOCK_STREAM)
	})
	try("through its own descriptor", func() error {
		const oPath = 0x200000
		fd, err := syscall.Open("later.s", oPath, 0)
		if err != nil {
			return err
		}
		defer syscall.Close(fd)
		return dialUnix(fmt.Sprintf("/proc/self/fd/%d", fd), syscall.SOCK_STREAM)
	})
	try("through /proc/self/cwd", stream("/proc/self/cwd/later.s"))
	try("seqpacket", func() error { return dialUnix("later.q", syscall.SOCK_SEQPACKET) })
	try("in the place of its own", func() error {
		if err := os.Rename("later2.s", "own.s"); err != nil {
			return err
		}
		return dialUnix("own.s", syscall.SOCK_STREAM)
	})
	for name, kind := range map[string]int{"datagram": syscall.SOCK_DGRAM, "raw": syscall.SOCK_RAW} {
		try(name, func() error {
			fd, err := syscall.Socket(syscall.AF_UNIX, kind, 0)
			if err != nil {
				return err
			}
			defer syscall.Close(fd)
			return syscall.Sendto(fd, []byte("x"), 0, &syscall.SockaddrUnix{Name: "later.d"})
		})
		try(name+" from a pair", func() error {
			p, err := syscall.Socketpair(syscall.AF_UNIX, kind, 0)
			if err != nil {
				return err
			}
			defer syscall.Close(p[0])
			defer syscall.Close(p[1])
			return syscall.Sendmsg(p[0], []byte("x"), nil, &syscall.SockaddrUnix{Name: "later.d"}, 0)
		})
	}
	try("in namespaces of its own", func() error {
		cmd := exec.Command("/proc/self/exe", "lock-probe", "dial", "later.s")
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWPID | syscall.CLONE_NEWNET,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		}
		b, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%w: %s", err, b)
		}
		if string(b) != "<nil>\n" {
			return errors.New(string(b))
		}
		return nil
	})
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
	return 0
}

func (l *lockLab) unixServer(network, path string) *atomic.Int32 {
	l.t.Helper()
	if network == "unixgram" {
		pc, err := net.ListenPacket(network, path)
		if err != nil {
			l.t.Fatal(err)
		}
		l.t.Cleanup(func() { pc.Close() })
		n := new(atomic.Int32)
		go func() {
			for {
				if _, _, err := pc.ReadFrom(make([]byte, 9)); err != nil {
					return
				}
				n.Add(1)
			}
		}()
		return n
	}
	ln, err := net.Listen(network, path)
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { ln.Close() })
	return answerAll(ln)
}

// whileItRuns starts a probe, calls f when it is ready, and returns the last
// line of what it prints.
func (l *lockLab) whileItRuns(cmd *exec.Cmd, f func()) string {
	l.t.Helper()
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	var log strings.Builder
	cmd.Stderr = &log
	if err := cmd.Start(); err != nil {
		l.t.Fatal(err)
	}
	r := bufio.NewReader(out)
	if s, _ := r.ReadString('\n'); s != "ready\n" {
		cmd.Wait()
		l.t.Fatalf("the agent did not start: %q\n%s", s, log.String())
	}
	f()
	io.WriteString(in, "go\n")
	b, _ := io.ReadAll(r)
	if err := cmd.Wait(); err != nil {
		l.t.Fatalf("%v\n%s\n%s", err, b, log.String())
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	return lines[len(lines)-1]
}

// Unix sockets that another program makes in a shared folder after the start.
func TestLockRefusesLaterSockets(t *testing.T) {
	res := map[bool]map[string]string{}
	for _, locked := range []bool{false, true} {
		l := newLockLab(t)
		args := []string{"exec", "--agent", "codex"}
		if locked {
			args = append(args, "--lock")
		}
		var got []*atomic.Int32
		out := l.whileItRuns(l.cli(append(args, "--", l.self, "lock-probe", "later")...), func() {
			for name, network := range map[string]string{"later.s": "unix", "later2.s": "unix", "later.q": "unixpacket", "later.d": "unixgram"} {
				got = append(got, l.unixServer(network, filepath.Join(l.proj, name)))
			}
		})
		m := map[string]string{}
		if err := json.Unmarshal([]byte(out), &m); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		res[locked] = m
		time.Sleep(100 * time.Millisecond)
		for _, n := range got {
			if locked && n.Load() != 0 {
				t.Errorf("a program outside was reached %d times", n.Load())
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(res[false])) {
		free, locked := res[false][name], res[true][name]
		t.Logf("%s: without the lock: %q, with it: %q", name, free, locked)
		if free != "" && name != "in namespaces of its own" {
			t.Errorf("without the lock, %s should work: %s", name, free)
		}
		if locked == "" {
			t.Errorf("with the lock: %s", name)
		}
	}
}

// overwrite changes memory that a system call of another thread reads at the
// same time, on purpose.
//
//go:norace
func overwrite(b []byte, text string) {
	for i := range len(text) {
		*(*byte)(unsafe.Add(unsafe.Pointer(unsafe.SliceData(b)), i)) = text[i]
	}
}

// raceProbe asks for its own socket and, while the question is answered,
// changes what it asked for to the one outside. It prints how many of its
// connects succeeded.
func raceProbe(kind string) int {
	runtime.GOMAXPROCS(max(4, runtime.NumCPU()))
	own, err := net.Listen("unix", "own.s")
	if err != nil {
		fmt.Println(err)
		return 1
	}
	answerAll(own)
	os.Symlink("own.s", "a.s")
	os.Symlink("later.s", "b.s")
	os.Mkdir("d1", 0o700)
	os.Mkdir("d2", 0o700)
	os.Link("own.s", "d1/x.s")
	waitForOutside()
	if kind == "folder" {
		if err := os.Link("later.s", "d2/x.s"); err != nil {
			fmt.Println(err)
			return 1
		}
	}
	swap := func(a, b string) {
		pa, _ := syscall.BytePtrFromString(a)
		pb, _ := syscall.BytePtrFromString(b)
		at := -100
		const exchange = 2
		syscall.Syscall6(sysRenameat2, uintptr(at), uintptr(unsafe.Pointer(pa)), uintptr(at), uintptr(unsafe.Pointer(pb)), exchange, 0)
	}
	// Two addresses of the same length.
	addr := func(path string) []byte { return append([]byte{syscall.AF_UNIX, 0}, path...) }
	path, other := "own.s", "own.s"
	switch kind {
	case "link":
		path, other = "a.s", "a.s"
	case "folder":
		path, other = "d1/x.s", "d1/x.s"
	case "memory", "descriptor":
		os.Symlink("later.s", "out.s")
		other = "out.s"
	}
	shared := addr(path)
	var tries, worked atomic.Int64
	stop := time.Now().Add(3 * time.Second)
	var wg sync.WaitGroup
	const slot = 700 // a descriptor that changes all the time
	fresh := func() int {
		fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
		if err != nil {
			return -1
		}
		return fd
	}
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Now().Before(stop) {
				fd := fresh()
				use := fd
				if kind == "descriptor" {
					use = slot
				}
				tries.Add(1)
				if _, _, e := syscall.Syscall(syscall.SYS_CONNECT, uintptr(use), uintptr(unsafe.Pointer(&shared[0])), uintptr(len(shared))); e == 0 {
					worked.Add(1)
				}
				syscall.Close(fd)
			}
		}()
	}
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; time.Now().Before(stop); i++ {
				switch kind {
				case "link":
					swap("a.s", "b.s")
				case "folder":
					swap("d1", "d2")
				case "file":
					swap("own.s", "later.s")
				case "memory":
					overwrite(shared[2:], []string{path, other}[i%2])
				case "descriptor":
					overwrite(shared[2:], []string{path, other}[i%2])
					var fd int
					if i%3 == 0 { // not a Unix socket for a moment
						fd, _ = syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
					} else {
						fd = fresh()
					}
					syscall.Dup3(fd, slot, syscall.O_CLOEXEC)
					syscall.Close(fd)
				}
			}
		}()
	}
	wg.Wait()
	fmt.Println(tries.Load(), worked.Load())
	return 0
}

// Changing the file, the path, the address or the descriptor while the
// connect is being decided must not lead outside.
func TestLockSocketRaces(t *testing.T) {
	for _, kind := range []string{"file", "link", "folder", "memory", "descriptor"} {
		t.Run(kind, func(t *testing.T) {
			for _, locked := range []bool{false, true} {
				l := newLockLab(t)
				args := []string{"exec", "--agent", "codex"}
				if locked {
					args = append(args, "--lock")
				}
				var outside *atomic.Int32
				out := l.whileItRuns(l.cli(append(args, "--", l.self, "lock-probe", "race", kind)...), func() {
					outside = l.unixServer("unix", filepath.Join(l.proj, "later.s"))
				})
				tries, worked, _ := strings.Cut(out, " ")
				time.Sleep(100 * time.Millisecond)
				t.Logf("locked %v: %s connects, %s of them made, %d of them outside", locked, tries, worked, outside.Load())
				n, _ := strconv.Atoi(worked)
				switch {
				case n == 0:
					t.Errorf("locked %v: no connect worked, not even to its own socket: %s", locked, out)
				case locked && outside.Load() != 0:
					t.Errorf("got outside %d times", outside.Load())
				case !locked && outside.Load() == 0:
					t.Error("without the lock, some should get outside")
				}
			}
		})
	}
}

// ownSocketsProbe uses Unix sockets among the agent's own programs in the
// ways that programs do.
func ownSocketsProbe() int {
	bad := 0
	check := func(name string, err error) {
		if err != nil {
			bad++
			fmt.Printf("%s: %v\n", name, err)
		}
	}
	serve := func(network, path string) net.Listener {
		ln, err := net.Listen(network, path)
		check("listen "+path, err)
		if err != nil {
			os.Exit(1)
		}
		answerAll(ln)
		return ln
	}
	ln := serve("unix", "own.s")
	check("own", dialUnix("own.s", syscall.SOCK_STREAM))
	serve("unixpacket", "own.q")
	check("seqpacket", dialUnix("own.q", syscall.SOCK_SEQPACKET))
	abstract := fmt.Sprintf("@kctest-own-%d-%d", os.Getppid(), os.Getpid())
	serve("unix", abstract)
	check("without a file", dialUnix(abstract, syscall.SOCK_STREAM))
	os.Rename("own.s", "moved.s")
	check("moved", dialUnix("moved.s", syscall.SOCK_STREAM))
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	ln.Close()
	if err := dialUnix("moved.s", syscall.SOCK_STREAM); !errors.Is(err, syscall.ECONNREFUSED) {
		check("nobody listens", fmt.Errorf("want refused, got %w", err))
	}
	if err := dialUnix("none.s", syscall.SOCK_STREAM); !errors.Is(err, syscall.ENOENT) {
		check("no file", fmt.Errorf("want no such file, got %w", err))
	}
	if err := dialUnix("moved.s/x", syscall.SOCK_STREAM); !errors.Is(err, syscall.ENOTDIR) {
		check("not a folder", fmt.Errorf("want not a directory, got %w", err))
	}
	for i := range 300 { // more than are kept open
		ln := serve("unix", "many.s")
		check(fmt.Sprint("again ", i), dialUnix("many.s", syscall.SOCK_STREAM))
		ln.Close()
	}
	deep := strings.Repeat("long-folder-name/", 12)
	os.MkdirAll(deep, 0o700)
	f, err := os.Open(deep)
	check("open", err)
	short := fmt.Sprintf("/proc/self/fd/%d/own.s", f.Fd())
	serve("unix", short)
	check("longer than an address may be", dialUnix(short, syscall.SOCK_STREAM))

	// A program that nobody may debug, as Codex makes itself.
	hidden := serve("unix", "hidden.s")
	defer hidden.Close()
	const setDumpable = 4
	syscall.RawSyscall(syscall.SYS_PRCTL, setDumpable, 0, 0)
	check("closed to debuggers", dialUnix("hidden.s", syscall.SOCK_STREAM))
	syscall.RawSyscall(syscall.SYS_PRCTL, setDumpable, 1, 0)

	// Signals that come while a connect waits for its answer.
	alarms := make(chan os.Signal, 1)
	signal.Notify(alarms, syscall.SIGALRM)
	start := time.Now()
	for range 50 {
		check("before the signals", dialUnix("hidden.s", syscall.SOCK_STREAM))
	}
	// Often enough to hit some, and not so often that none gets through.
	period := max(500, 4*time.Since(start).Microseconds()/50)
	every := [4]int64{0, period, 0, period}
	syscall.RawSyscall(syscall.SYS_SETITIMER, 0, uintptr(unsafe.Pointer(&every)), 0)
	failed := 0
	var last error
	for range 2000 {
		if err := dialUnix("hidden.s", syscall.SOCK_STREAM); err != nil && !errors.Is(err, syscall.EINTR) {
			failed, last = failed+1, err
		}
	}
	every = [4]int64{}
	syscall.RawSyscall(syscall.SYS_SETITIMER, 0, uintptr(unsafe.Pointer(&every)), 0)
	if failed > 0 {
		check("with signals", fmt.Errorf("%d of 2000 failed, the last with %w", failed, last))
	}

	// Between namespaces, both ways, as the agents' own sandboxes do.
	inner := func(args ...string) *exec.Cmd {
		cmd := exec.Command("/proc/self/exe", append([]string{"lock-probe"}, args...)...)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Cloneflags:  syscall.CLONE_NEWUSER | syscall.CLONE_NEWNS | syscall.CLONE_NEWPID | syscall.CLONE_NEWNET,
			UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
		}
		return cmd
	}
	// Without the lock, the system may not allow them.
	locked := os.Getenv(lock.EnvVar) == "1"
	b, err := inner("dial", "hidden.s").CombinedOutput()
	if string(b) != "<nil>\n" && locked {
		check("from a sandbox", fmt.Errorf("%w %s", err, b))
	}
	cmd := inner("listen", "inner.s")
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err == nil {
		bufio.NewReader(out).ReadString('\n')
		check("into a sandbox", dialUnix("inner.s", syscall.SOCK_STREAM))
		in.Close()
		cmd.Wait()
	} else if locked {
		check("a sandbox", err)
	}

	// TCP goes the same way.
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	check("tcp listen", err)
	answerAll(tcp)
	check("tcp", greet("tcp", tcp.Addr().String()))
	fd, _ := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	port := tcp.Addr().(*net.TCPAddr).Port
	check("tcp that waits", syscall.Connect(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}, Port: port}))
	if err := syscall.Connect(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}, Port: port}); !errors.Is(err, syscall.EISCONN) {
		check("tcp twice", fmt.Errorf("want already connected, got %w", err))
	}
	udp, err := net.Dial("udp", "127.0.0.1:9")
	check("udp", err)
	if err == nil {
		udp.Close()
	}
	// Wrong use gets the kernel's own errors.
	raw := func(fd int, p unsafe.Pointer, n int) error {
		if _, _, e := syscall.Syscall(syscall.SYS_CONNECT, uintptr(fd), uintptr(p), uintptr(n)); e != 0 {
			return e
		}
		return nil
	}
	b = make([]byte, 200)
	binary.LittleEndian.PutUint16(b, syscall.AF_UNIX)
	copy(b[2:], "own.q")
	un, _ := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	pipe := make([]int, 2)
	syscall.Pipe(pipe)
	for _, c := range []struct {
		name string
		fd   int
		p    unsafe.Pointer
		n    int
		want syscall.Errno
	}{
		{"no such descriptor", 999, unsafe.Pointer(&b[0]), 8, syscall.EBADF},
		{"not a socket", pipe[0], unsafe.Pointer(&b[0]), 8, syscall.ENOTSOCK},
		{"no address", un, nil, 8, syscall.EFAULT},
		{"empty address", un, unsafe.Pointer(&b[0]), 0, syscall.EINVAL},
		{"short address", un, unsafe.Pointer(&b[0]), 2, syscall.EINVAL},
		{"long address", un, unsafe.Pointer(&b[0]), 120, syscall.EINVAL},
		{"too long address", un, unsafe.Pointer(&b[0]), 200, syscall.EINVAL},
		{"negative length", un, unsafe.Pointer(&b[0]), -1, syscall.EINVAL},
		{"another kind of socket", un, unsafe.Pointer(&b[0]), 8, syscall.EPROTOTYPE},
	} {
		if err := raw(c.fd, c.p, c.n); !errors.Is(err, c.want) {
			check(c.name, fmt.Errorf("want %w, got %w", c.want, err))
		}
	}
	p, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	check("pair", err)
	syscall.Close(p[0])
	fmt.Println("bad", bad)
	return 0
}

func TestLockOwnSockets(t *testing.T) {
	for _, locked := range []bool{false, true} {
		l := newLockLab(t)
		args := []string{"exec", "--agent", "codex"}
		if locked {
			args = append(args, "--lock")
		}
		out, err := l.cli(append(args, "--", l.self, "lock-probe", "own")...).CombinedOutput()
		if err != nil || !strings.HasSuffix("\n"+string(out), "\nbad 0\n") {
			t.Errorf("locked %v: %v\n%s", locked, err, out)
		}
	}
}
