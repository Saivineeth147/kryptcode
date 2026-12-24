// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package lock

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

// The network and mount namespaces do the main work. The filter closes what
// they leave open:
//
//   - socket families other than Unix, IPv4, IPv6 and netlink. AF_VSOCK, for
//     one, reaches the host of a virtual machine from any network namespace.
//   - io_uring, which opens sockets without the socket system call.
//   - TIOCSTI and TIOCLINUX, which type into the terminal the agent shares
//     with the shell that started it. That shell runs outside the lock.
//   - open_by_handle_at, which opens files without their path.
//   - connect and listen, for which it asks process 1: see sockets_linux.go.
//   - Unix datagram sockets, also in pairs. They can send to a program without
//     a connect, to an address that a filter cannot see. SOCK_RAW is another
//     name for them.
//   - system calls of another architecture (32-bit programs), whose numbers
//     mean something else.
const (
	bpfLoad  = syscall.BPF_LD | syscall.BPF_W | syscall.BPF_ABS
	bpfEqual = syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K
	bpfAtMin = syscall.BPF_JMP | syscall.BPF_JGE | syscall.BPF_K
	bpfAnd   = syscall.BPF_ALU | syscall.BPF_AND | syscall.BPF_K
	bpfRet   = syscall.BPF_RET | syscall.BPF_K

	retAllow = 0x7fff0000
	retAsk   = 0x7fc00000
	retErrno = 0x00050000

	// offsets in struct seccomp_data; both architectures are little-endian
	offNumber = 0
	offArch   = 4
	offArg0   = 16
	offArg1   = 24

	x32Bit = 0x40000000 // set in the numbers of the x32 variant of amd64

	socketType = 0xf // the rest of the argument is flags

	seccompSetFilter = 1
	flagNewListener  = 1 << 3
	flagWaitKillable = 1 << 5 // since Linux 5.19
)

func filter(arch, openByHandleAt uint32) []syscall.SockFilter {
	fail := func(e syscall.Errno) syscall.SockFilter {
		return syscall.SockFilter{Code: bpfRet, K: retErrno | uint32(e)} //nolint:gosec // error numbers are small
	}
	load := func(off uint32) syscall.SockFilter { return syscall.SockFilter{Code: bpfLoad, K: off} }
	// equal goes on to the next instruction plus yes or no.
	equal := func(v uint32, yes, no uint8) syscall.SockFilter {
		return syscall.SockFilter{Code: bpfEqual, Jt: yes, Jf: no, K: v}
	}
	allow := syscall.SockFilter{Code: bpfRet, K: retAllow}
	return []syscall.SockFilter{
		load(offArch),
		equal(arch, 1, 0),
		fail(syscall.ENOSYS),
		load(offNumber),
		{Code: bpfAtMin, Jt: 0, Jf: 1, K: x32Bit},
		fail(syscall.ENOSYS),
		equal(sysIOURingSetup, 0, 1),
		fail(syscall.ENOSYS),
		equal(openByHandleAt, 0, 1),
		fail(syscall.EPERM),

		equal(syscall.SYS_IOCTL, 0, 5),
		load(offArg1), // the kernel looks at the low 32 bits only, and so does this
		equal(tiocsti, 1, 0),
		equal(tioclinux, 0, 1),
		fail(syscall.EPERM),
		allow,

		equal(syscall.SYS_CONNECT, 1, 0),
		equal(syscall.SYS_LISTEN, 0, 1),
		{Code: bpfRet, K: retAsk},

		equal(syscall.SYS_SOCKETPAIR, 7, 0), // to the type: there are no pairs of other families
		equal(syscall.SYS_SOCKET, 0, 11),
		load(offArg0),
		equal(syscall.AF_UNIX, 4, 0),
		equal(syscall.AF_INET, 8, 0),
		equal(syscall.AF_INET6, 7, 0),
		equal(syscall.AF_NETLINK, 6, 0),
		fail(syscall.EAFNOSUPPORT),
		load(offArg1),
		{Code: bpfAnd, K: socketType},
		equal(syscall.SOCK_STREAM, 2, 0),
		equal(syscall.SOCK_SEQPACKET, 1, 0),
		fail(syscall.EPROTONOSUPPORT),
		allow,
	}
}

// installFilter puts the filter on the calling thread and all it starts. It
// returns the descriptor on which the kernel asks. no_new_privs has to be
// set.
func installFilter() (int, error) {
	arch, openByHandleAt := uint32(0xc000003e), uint32(304) // AUDIT_ARCH_X86_64
	if runtime.GOARCH == "arm64" {
		arch, openByHandleAt = 0xc00000b7, 265 // AUDIT_ARCH_AARCH64
	}
	f := filter(arch, openByHandleAt)
	prog := syscall.SockFprog{Len: uint16(len(f)), Filter: &f[0]} //nolint:gosec // a few dozen instructions
	var e syscall.Errno
	// A signal would otherwise break off a connect that is being made.
	for _, flags := range []uintptr{flagNewListener | flagWaitKillable, flagNewListener} {
		var fd uintptr
		//nolint:gosec // the system call takes a pointer
		if fd, _, e = syscall.Syscall(sysSeccomp, seccompSetFilter, flags, uintptr(unsafe.Pointer(&prog))); e == 0 {
			return int(fd), nil
		}
		if e != syscall.EINVAL {
			break
		}
	}
	if e == syscall.EBUSY {
		return 0, errors.New("another program already answers for the system calls made here, as inside another lock or in some containers")
	}
	return 0, fmt.Errorf("install the system call filter: %w", e)
}
