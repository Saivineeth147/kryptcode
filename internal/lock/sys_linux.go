// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package lock

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// Numbers the syscall package does not have. They are the same on every
// architecture.
const (
	sysIOURingSetup = 425
	sysCloseRange   = 436
	sysMountSetattr = 442

	sysPidfdOpen  = 434
	sysPidfdGetfd = 438

	oPath             = 0x200000
	closeRangeCloexec = 4
	atRecursive       = 0x8000
	mountAttrRdonly   = 1

	prSetDumpable      = 4
	prCapbsetDrop      = 24
	prSetNoNewPrivs    = 38
	prCapAmbient       = 47
	prCapAmbientLower  = 3
	linuxCapabilityV3  = 0x20080522
	capNetBindService  = 10
	capNetAdmin        = 12
	capSetpcap         = 8
	capSysChroot       = 18
	capSysPtrace       = 19
	capSysAdmin        = 21
	ioctlSetIfaceFlags = 0x8914
	tiocsti            = 0x5412
	tioclinux          = 0x541c
)

func prctl(op, a, b uintptr) error {
	if _, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, op, a, b, 0, 0, 0); e != 0 {
		return e
	}
	return nil
}

// setReadOnly makes the mount at path read-only, with all mounts below it if
// deep is set.
func setReadOnly(path string, deep bool) error {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	attr := struct{ set, clr, propagation, userns uint64 }{set: mountAttrRdonly}
	flags := uintptr(0)
	if deep {
		flags = atRecursive
	}
	cwd := -100 // AT_FDCWD
	//nolint:gosec // the system call takes pointers
	if _, _, e := syscall.Syscall6(sysMountSetattr, uintptr(cwd), uintptr(unsafe.Pointer(p)), flags, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0); e != 0 {
		return &os.PathError{Op: "make read-only", Path: path, Err: e}
	}
	return nil
}

// closeOnExecFrom marks every descriptor from first on to be closed at exec.
func closeOnExecFrom(first uintptr) error {
	if _, _, e := syscall.RawSyscall(sysCloseRange, first, uintptr(^uint32(0)), closeRangeCloexec); e != 0 {
		return fmt.Errorf("close_range: %w", e)
	}
	return nil
}

// loopbackUp switches on the loopback interface of a new network namespace.
func loopbackUp() error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	var req struct {
		name  [16]byte
		flags uint16
		_     [22]byte
	}
	copy(req.name[:], "lo")
	req.flags = syscall.IFF_UP | syscall.IFF_RUNNING
	//nolint:gosec // the system call takes a pointer
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), ioctlSetIfaceFlags, uintptr(unsafe.Pointer(&req))); e != 0 {
		return fmt.Errorf("switch on loopback: %w", e)
	}
	return nil
}

// dropPrivileges takes from the calling thread, and from what it starts, the
// capabilities it had to set up the lock and any way to gain new ones. Those
// in the set keep stay.
func dropPrivileges(keep uint64) error {
	for c := uintptr(0); c < 64; c++ {
		if keep&(1<<c) != 0 {
			continue
		}
		err := prctl(prCapbsetDrop, c, 0)
		if err == nil {
			err = prctl(prCapAmbient, prCapAmbientLower, c)
		}
		if err != nil {
			if err == syscall.EINVAL && c > capSysAdmin { //nolint:errorlint // prctl returns the plain number
				break // past the last capability this kernel knows
			}
			return fmt.Errorf("drop capability %d: %w", c, err)
		}
	}
	if err := setCaps(keep, keep, keep); err != nil {
		return err
	}
	if err := prctl(prSetNoNewPrivs, 1, 0); err != nil {
		return fmt.Errorf("set no_new_privs: %w", err)
	}
	return nil
}

// setCaps sets the capabilities of the calling thread.
func setCaps(effective, permitted, inheritable uint64) error {
	hdr := struct {
		version uint32
		pid     int32
	}{version: linuxCapabilityV3}
	var data [2]struct{ effective, permitted, inheritable uint32 }
	for i := range data {
		data[i].effective = uint32(effective >> (32 * i))     //nolint:gosec // half of it each time
		data[i].permitted = uint32(permitted >> (32 * i))     //nolint:gosec // the same
		data[i].inheritable = uint32(inheritable >> (32 * i)) //nolint:gosec // the same
	}
	//nolint:gosec // the system call takes pointers
	if _, _, e := syscall.RawSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0); e != 0 {
		return fmt.Errorf("set capabilities: %w", e)
	}
	return nil
}
