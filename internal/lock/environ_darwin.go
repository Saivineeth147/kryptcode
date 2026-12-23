// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package lock

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

// macOS shows the arguments and the environment that a program was started
// with to every program of the same user, and its sandbox has no rule that
// stops that. So KryptCode wipes its own (WipeEnv), and a lock is refused
// while another program shows one of KryptCode's secrets (exposed).

// WipeEnv overwrites the values of the variables for which secret is true
// where the system reads the environment of this process from. os.Getenv
// still has them.
func WipeEnv(secret func(name string) bool) {
	// The kernel puts the arguments and then the variables one after the
	// other, each ending in a zero byte. os.Args points there, while Go
	// keeps the variables as copies.
	last := len(os.Args) - 1
	for last >= 0 && os.Args[last] == "" {
		last--
	}
	if last < 0 {
		return
	}
	skip := len(os.Args[last]) + len(os.Args) - last                        // empty arguments after it take one byte each
	p := unsafe.Add(unsafe.Pointer(unsafe.StringData(os.Args[last])), skip) //nolint:gosec // see above
	known := map[string]bool{}
	for _, kv := range syscall.Environ() {
		known[kv] = true
	}
	for range known {
		n := 0
		for *(*byte)(unsafe.Add(p, n)) != 0 {
			n++
		}
		kv := unsafe.Slice((*byte)(p), n)
		if !known[string(kv)] {
			return // not what this expects, so better leave it alone
		}
		if name, value, _ := bytes.Cut(kv, []byte("=")); secret(string(name)) {
			clear(value)
		}
		p = unsafe.Add(p, n+1)
	}
}

const (
	ctlKern       = 1
	kernProc      = 14
	kernProcUID   = 5
	kernProcargs2 = 49
	sizeofKinfo   = 648 // struct kinfo_proc
	offsetPid     = 40  // kp_proc.p_pid
)

// exposed refuses if a process of this user shows a secret: reveals names
// the secret that a text gives away, or is empty.
func exposed(reveals func(text string) string) error {
	buf := make([]byte, 4<<20)
	n, err := sysctl([]int32{ctlKern, kernProc, kernProcUID, int32(os.Getuid())}, buf) //nolint:gosec // a user id
	if err != nil {
		return fmt.Errorf("cannot list the running programs: %w", err)
	}
	if n%sizeofKinfo != 0 {
		return fmt.Errorf("cannot list the running programs: this macOS lists them in another form")
	}
	if _, err := procArgs(int32(os.Getpid())); err != nil { //nolint:gosec // a process id
		return fmt.Errorf("cannot check what other programs show: %w", err)
	}
	for at := 0; at < n; at += sizeofKinfo {
		pid := int32(binary.LittleEndian.Uint32(buf[at+offsetPid:])) //nolint:gosec // a process id
		text, err := procArgs(pid)
		if err != nil {
			continue // it has ended, or shows nothing to anyone
		}
		for _, s := range text {
			if what := reveals(s); what != "" {
				where := "environment"
				if _, _, ok := strings.Cut(s, "="); !ok {
					where = "command line"
				}
				return fmt.Errorf("process %d (%s) has %s in its %s, which macOS shows to every program of yours, also inside the lock. End that program, or start it again without it. Set such variables only in the terminal that runs kryptcode run", pid, text[0], what, where)
			}
		}
	}
	return nil
}

// procArgs returns the program, the arguments and the environment of a
// process, as far as the system shows them.
func procArgs(pid int32) ([]string, error) {
	buf := make([]byte, 1<<20) // ARG_MAX; the call takes no more
	n, err := sysctl([]int32{ctlKern, kernProcargs2, pid}, buf)
	if err != nil {
		return nil, err
	}
	if n < 4 {
		return nil, syscall.EINVAL
	}
	var out []string
	for s := range bytes.SplitSeq(buf[4:n], []byte{0}) { // the first four are the number of arguments
		if len(s) > 0 {
			out = append(out, string(s))
		}
	}
	if len(out) == 0 {
		return nil, syscall.EINVAL
	}
	return out, nil
}

func sysctl(mib []int32, buf []byte) (int, error) {
	const sysSysctl = 202
	n := uintptr(len(buf))
	_, _, e := syscall.Syscall6(sysSysctl, uintptr(unsafe.Pointer(&mib[0])), uintptr(len(mib)), //nolint:gosec // as sysctl(3) wants it
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0, 0) //nolint:gosec // same
	if e != 0 {
		return 0, e
	}
	return int(n), nil //nolint:gosec // at most len(buf)
}
