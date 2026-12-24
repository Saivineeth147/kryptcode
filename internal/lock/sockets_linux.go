// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package lock

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

// The agent shares your home folder with programs outside. A Unix socket
// that one of them puts there can be connected to by everyone who can write
// to the file, and neither a network nor a mount namespace changes that. The
// sockets that exist when the agent starts are covered with a mount. This is
// about the ones that come later.
//
// The kernel stops the agent at every connect and listen and asks process 1
// of the lock, which is this code. A program that listens on a Unix socket
// inside has its socket's file remembered. A connect is only made to a file
// that is remembered. Everything else is refused, as if nobody listened.
//
// The agent can change its memory, its descriptors and the files on the way
// while it is being asked. So process 1 never tells the kernel to go on with
// a connect of the agent's. It takes a copy of the descriptor and of the
// address, finds out which remembered file the path leads to, and connects
// the socket to that file itself, through the descriptor it has kept since
// the listen. A file is the file of one socket for good, because bind always
// makes a new one. So whatever changes in the meantime, the other end of
// such a connection is a program inside.
type sockets struct {
	listener int // where the kernel asks
	proc     int // this process's descriptors, as a folder

	mu     sync.Mutex
	known  map[fileID]int       // files of sockets made inside, and a descriptor that holds each
	prune  int                  // look for removed files at this many
	untold map[uint32][6]uint64 // threads that a signal kept from hearing that they are connected
}

type fileID struct{ dev, ino uint64 }

// What the kernel sends and expects, from linux/seccomp.h.
type (
	notice struct {
		id   uint64
		pid  uint32 // the thread, as this process sees it
		_    uint32
		nr   int32
		_    uint32
		_    uint64
		args [6]uint64
	}
	answer struct {
		id    uint64
		val   int64
		errno int32
		flags uint32
	}
)

const (
	notifRecv    = 0xc0502100
	notifSend    = 0xc0182101
	notifValid   = 0x40082102
	answerGoOn   = 1 // the kernel does the system call as usual
	siocUnixFile = 0x89e0

	soDomain    = 39
	pidfdThread = syscall.O_EXCL

	maxAddr     = 128 // sockaddr_storage
	maxUnixAddr = 110 // sockaddr_un
)

func newSockets(listener int) (*sockets, error) {
	proc, err := syscall.Open("/proc/self/fd", oPath|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: "/proc/self/fd", Err: err}
	}
	return &sockets{listener: listener, proc: proc, known: map[fileID]int{}, prune: 64, untold: map[uint32][6]uint64{}}, nil
}

// serve answers until the process ends.
func (s *sockets) serve() {
	busy := map[uint32]chan struct{}{} // threads whose last question may still be in work
	for {
		n := new(notice)
		if err := ioctl(s.listener, notifRecv, unsafe.Pointer(n)); err != nil { //nolint:gosec // the system call takes a pointer
			if errors.Is(err, syscall.EINTR) || errors.Is(err, syscall.ENOENT) {
				continue // ENOENT: the one who asked is gone
			}
			// Without answers no connect can succeed, so this is safe, but
			// the agent would hang.
			fmt.Fprintln(os.Stderr, "kryptcode: the lock cannot go on:", err)
			os.Exit(1)
		}
		for pid, done := range busy {
			select {
			case <-done:
				delete(busy, pid)
			default:
			}
		}
		before, done := busy[n.pid], make(chan struct{})
		busy[n.pid] = done
		go func() {
			defer close(done)
			if before != nil {
				<-before // see made
			}
			a := answer{id: n.id}
			switch n.nr {
			case syscall.SYS_LISTEN:
				if err := s.listen(n); err != nil {
					a.errno = -int32(errno(err)) //nolint:gosec // error numbers are small
				} else {
					a.flags = answerGoOn // nothing is decided by it
				}
			case syscall.SYS_CONNECT:
				// This changes the thread for good, so it is not reused.
				runtime.LockOSThread()
				err := s.connect(n)
				if s.wasMade(n) && errors.Is(err, syscall.EISCONN) {
					err = nil
				}
				if err != nil {
					a.errno = -int32(errno(err)) //nolint:gosec // error numbers are small
				}
			default:
				a.errno = -int32(syscall.ENOSYS)
			}
			//nolint:gosec // the system call takes a pointer
			if err := ioctl(s.listener, notifSend, unsafe.Pointer(&a)); err != nil && n.nr == syscall.SYS_CONNECT && a.errno == 0 {
				s.made(n) // the one who asked is gone, or a signal came
			}
		}()
	}
}

// Before Linux 5.19, a signal ends the wait for the answer, and the kernel
// then asks the same again. The connection may be made by then, which must
// not turn into an error. This is why the questions of one thread are
// answered one after the other.
func (s *sockets) made(n *notice) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.untold) > 1000 {
		clear(s.untold) // most of them are gone
	}
	s.untold[n.pid] = n.args
}

// wasMade says whether this is such a second question.
func (s *sockets) wasMade(n *notice) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	args, ok := s.untold[n.pid]
	delete(s.untold, n.pid)
	return ok && args == n.args
}

func errno(err error) syscall.Errno {
	var e syscall.Errno
	if errors.As(err, &e) && e != 0 {
		return e
	}
	return syscall.EACCES
}

// asking reports whether the thread still waits for this answer. If so, what
// was opened by its number before was its own, not that of a later process
// with the same number.
func (s *sockets) asking(n *notice) error {
	id := n.id
	return ioctl(s.listener, notifValid, unsafe.Pointer(&id)) //nolint:gosec // the system call takes a pointer
}

// listen remembers the file of a Unix socket that begins to listen.
func (s *sockets) listen(n *notice) error {
	fd, err := s.take(n, n.args[0])
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	if domain, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, soDomain); err != nil || domain != syscall.AF_UNIX {
		return nil //nolint:nilerr // no Unix socket; the kernel has the right answer
	}
	file, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), siocUnixFile, 0)
	if e == syscall.ENOENT || e == syscall.EINVAL {
		return nil // it has no file
	}
	if e != 0 {
		return e
	}
	syscall.CloseOnExec(int(file))
	if err := s.remember(int(file)); err != nil {
		_ = syscall.Close(int(file))
		return err
	}
	return nil
}

func identify(fd int) (fileID, *syscall.Stat_t, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return fileID{}, nil, err
	}
	return fileID{st.Dev, st.Ino}, &st, nil
}

// remember takes over file.
func (s *sockets) remember(file int) error {
	id, _, err := identify(file)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.known) >= s.prune {
		for id, fd := range s.known {
			if _, st, err := identify(fd); err == nil && st.Nlink == 0 {
				_ = syscall.Close(fd)
				delete(s.known, id)
			}
		}
		s.prune = max(64, 2*len(s.known))
	}
	if _, ok := s.known[id]; ok {
		_ = syscall.Close(file) // it listens again
		return nil
	}
	s.known[id] = file
	return nil
}

// find returns a new descriptor of a remembered file.
func (s *sockets) find(id fileID) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fd, ok := s.known[id]
	if !ok {
		return 0, syscall.ECONNREFUSED
	}
	own, _, e := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_DUPFD_CLOEXEC, 0)
	if e != 0 {
		return 0, e
	}
	return int(own), nil
}

// connect does what the agent asked for, if it is allowed.
func (s *sockets) connect(n *notice) error {
	// Only what is needed to look at the agent. In particular nothing that
	// would let the connect below do more than the agent's own.
	if err := setCaps(1<<capSysPtrace|1<<capSysChroot, 1<<capSysPtrace|1<<capSysChroot, 0); err != nil {
		return err
	}
	fd, err := s.take(n, n.args[0])
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	length := int32(n.args[2]) //nolint:gosec // an int, as the kernel sees it
	if length < 0 || length > maxAddr {
		return syscall.EINVAL
	}
	addr := make([]byte, maxAddr)[:length]
	if err := s.read(n, addr, n.args[1]); err != nil {
		return err
	}
	domain, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, soDomain)
	if err != nil {
		return err
	}
	// Without a name in the file system, a Unix socket is found only in the
	// network namespace, and there are only the agent's own.
	if domain != syscall.AF_UNIX || length <= 2 || length > maxUnixAddr || binary.LittleEndian.Uint16(addr) != syscall.AF_UNIX || addr[2] == 0 {
		return connectTo(fd, addr)
	}
	path, _, _ := strings.Cut(string(addr[2:]), "\x00")
	file, err := s.open(n, path)
	if err != nil {
		return err
	}
	defer syscall.Close(file)
	id, st, err := identify(file)
	if err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFSOCK {
		return syscall.ECONNREFUSED
	}
	inside, err := s.find(id)
	if err != nil {
		return err
	}
	defer syscall.Close(inside)
	if err := syscall.Fchdir(s.proc); err != nil {
		return err
	}
	to := append([]byte{syscall.AF_UNIX, 0}, strconv.Itoa(inside)...)
	return connectTo(fd, append(to, 0))
}

func connectTo(fd int, addr []byte) error {
	p := unsafe.Pointer(unsafe.SliceData(append(addr, 0))) //nolint:gosec // the system call takes a pointer; never an empty one
	if _, _, e := syscall.Syscall(syscall.SYS_CONNECT, uintptr(fd), uintptr(p), uintptr(len(addr))); e != 0 {
		return e
	}
	return nil
}

// open opens the file at path as the thread that asks would, and only to
// point at it. It leaves this thread in the other's folders.
func (s *sockets) open(n *notice, path string) (int, error) {
	const flags = oPath | syscall.O_CLOEXEC
	task := fmt.Sprintf("/proc/%d/", n.pid)
	// A way around the length limit of socket paths: a folder that the caller
	// has open. Here, the path would mean this process's descriptor.
	if rest, ok := strings.CutPrefix(path, "/proc/self/fd/"); ok {
		number, rest, _ := strings.Cut(rest, "/")
		at, err := strconv.ParseUint(number, 10, 31)
		if err != nil {
			return 0, syscall.ENOENT
		}
		dir, err := s.take(n, at)
		if err != nil {
			return 0, err
		}
		if rest == "" {
			return dir, nil
		}
		defer syscall.Close(dir)
		return syscall.Openat(dir, strings.TrimLeft(rest, "/"), flags, 0)
	}
	if err := syscall.Unshare(syscall.CLONE_FS); err != nil {
		return 0, err
	}
	root, err := syscall.Open(task+"root", flags|syscall.O_DIRECTORY, 0)
	if err != nil {
		return 0, err
	}
	defer syscall.Close(root)
	cwd, err := syscall.Open(task+"cwd", flags|syscall.O_DIRECTORY, 0)
	if err != nil {
		return 0, err
	}
	defer syscall.Close(cwd)
	if err := s.asking(n); err != nil {
		return 0, err
	}
	if err := syscall.Fchdir(root); err != nil {
		return 0, err
	}
	if err := syscall.Chroot("."); err != nil {
		return 0, err
	}
	if err := syscall.Fchdir(cwd); err != nil {
		return 0, err
	}
	return syscall.Open(path, flags, 0)
}

// take copies a descriptor of the thread that asks.
func (s *sockets) take(n *notice, number uint64) (int, error) {
	pidfd, _, e := syscall.Syscall(sysPidfdOpen, uintptr(n.pid), pidfdThread, 0)
	if e == syscall.EINVAL { // before Linux 6.9 only whole processes, by the number of the first thread
		pid, err := threadGroup(n.pid)
		if err != nil {
			return 0, err
		}
		pidfd, _, e = syscall.Syscall(sysPidfdOpen, uintptr(pid), 0, 0)
	}
	if e != 0 {
		return 0, e
	}
	defer syscall.Close(int(pidfd))
	if err := s.asking(n); err != nil {
		return 0, err
	}
	fd, _, e := syscall.Syscall(sysPidfdGetfd, pidfd, uintptr(uint32(number)), 0) //nolint:gosec // an int, as the kernel sees it
	if e != 0 {
		return 0, e
	}
	return int(fd), nil
}

func threadGroup(tid uint32) (int, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", tid))
	if err != nil {
		return 0, err
	}
	_, rest, ok := strings.Cut(string(b), "\nTgid:\t")
	line, _, _ := strings.Cut(rest, "\n")
	if !ok {
		return 0, syscall.ESRCH
	}
	return strconv.Atoi(line)
}

// read copies from the memory of the thread that asks. It does not use
// /proc/PID/mem, which is closed for programs that hide themselves from
// debuggers, as Codex does.
func (s *sockets) read(n *notice, b []byte, at uint64) error {
	if len(b) == 0 {
		return nil
	}
	local := syscall.Iovec{Base: &b[0], Len: uint64(len(b))}
	remote := struct{ base, length uint64 }{at, uint64(len(b))}
	//nolint:gosec // the system call takes pointers
	m, _, e := syscall.Syscall6(sysProcessVMReadv, uintptr(n.pid), uintptr(unsafe.Pointer(&local)), 1, uintptr(unsafe.Pointer(&remote)), 1, 0)
	if err := s.asking(n); err != nil {
		return err
	}
	if e != 0 && e != syscall.EFAULT {
		return e
	}
	if e != 0 || int(m) != len(b) {
		return syscall.EFAULT
	}
	return nil
}

func ioctl(fd int, req uintptr, p unsafe.Pointer) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(p)); e != 0 {
		return e
	}
	return nil
}

// checkSockets runs on a thread that has the filter. It tries whether a
// socket of a program without the filter is out of reach, and one of a
// program with it is not. without runs a
// function on a thread that does not have the filter.
func checkSockets(without func(func() error) error) error {
	dir, err := os.MkdirTemp("/dev/shm", "kc-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	listen := func(path string) (int, error) {
		fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
		if err != nil {
			return 0, err
		}
		if err = syscall.Bind(fd, &syscall.SockaddrUnix{Name: path}); err == nil {
			err = syscall.Listen(fd, 1)
		}
		return fd, err
	}
	try := func(path string) error {
		fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer syscall.Close(fd)
		return syscall.Connect(fd, &syscall.SockaddrUnix{Name: path})
	}
	foreign, own := filepath.Join(dir, "foreign"), filepath.Join(dir, "own")
	var fd int
	if err := without(func() (err error) { fd, err = listen(foreign); return err }); err != nil {
		return err
	}
	defer syscall.Close(fd)
	if err := without(func() error { return try(foreign) }); err != nil {
		return fmt.Errorf("the test socket does not work: %w", err)
	}
	if err := try(foreign); err == nil {
		return errors.New("a connection to a program outside got through")
	} else if !errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("a connection to a program outside was not refused as it should be: %w", err)
	}
	mine, err := listen(own)
	if err != nil {
		return fmt.Errorf("the agent could not use Unix sockets of its own: %w", err)
	}
	defer syscall.Close(mine)
	if err := try(own); err != nil {
		return fmt.Errorf("the agent could not use Unix sockets of its own: %w", err)
	}
	return nil
}
