// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package lock

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
)

const (
	stageSetup = "kryptcode-lock-setup"
	stageInit  = "kryptcode-lock-init"
	ready      = "ready"
)

// Stage runs a step of the lock if args, the program's whole argument list,
// ask for one. main calls it before anything else.
func Stage(args []string) (code int, ok bool) {
	if len(args) < 3 {
		return 0, false
	}
	switch args[0] {
	case stageSetup:
		setup(args[1:])
		return 1, true
	case stageInit:
		return runInit(args[1], args[2:]), true
	}
	return 0, false
}

// setup is process 1 of the new namespaces. It only returns on failure.
func setup(args []string) {
	runtime.LockOSThread() // capabilities and no_new_privs are the thread's
	if os.Getpid() != 1 {
		fmt.Fprintln(os.Stderr, "kryptcode: this step is only for kryptcode exec --lock")
		return
	}
	ctl := os.NewFile(ctlFD, "lock")
	in := bufio.NewReader(ctl)
	if err := trySetup(in); err != nil {
		_, _ = ctl.WriteString(err.Error()) // exec outside prints it
		return
	}
	// Wait until exec takes connections. If it is gone, so is the agent.
	if _, err := in.ReadBytes('\n'); err != nil {
		return
	}
	err := syscall.Exec("/proc/self/exe", append([]string{stageInit}, args...), os.Environ()) //nolint:gosec // this program again
	fmt.Fprintln(os.Stderr, "kryptcode: cannot start the agent inside the lock:", err)
}

// trySetup does all that can fail and ends by handing out the listeners.
func trySetup(in *bufio.Reader) error {
	line, err := in.ReadBytes('\n')
	if err != nil {
		return err
	}
	var p plan
	if err := json.Unmarshal(line, &p); err != nil {
		return err
	}
	if err := p.mount(); err != nil {
		return err
	}
	if err := loopbackUp(); err != nil {
		return err
	}
	files, err := listen(p.Ports)
	if err != nil {
		return err
	}
	// The old working directory may lie under a folder that is now hidden.
	if err := os.Chdir(p.Dir); err != nil {
		return err
	}
	// Whatever else was open when exec was called, a folder for example,
	// would be a way past the mounts. Go marks its own descriptors, but not
	// those that the shell passed on.
	if err := closeOnExecFrom(ctlFD + 1); err != nil {
		return err
	}
	if err := dropPrivileges(initCaps); err != nil {
		return err
	}
	fds := make([]int, 0, len(files))
	for _, f := range files {
		fds = append(fds, int(f.Fd()))
	}
	defer runtime.KeepAlive(files)
	return syscall.Sendmsg(ctlFD, []byte(ready), syscall.UnixRights(fds...), nil, 0)
}

// listen opens a listener on the loopback addresses for each port.
func listen(ports []int) ([]*os.File, error) {
	hosts := []string{"127.0.0.1", "::1"}
	if _, err := os.Stat("/proc/net/if_inet6"); err != nil {
		hosts = hosts[:1]
	}
	var files []*os.File
	for _, port := range ports {
		for _, h := range hosts {
			ln, err := new(net.ListenConfig).Listen(context.Background(), "tcp", net.JoinHostPort(h, fmt.Sprint(port)))
			if err != nil {
				return nil, err
			}
			f, err := ln.(*net.TCPListener).File()
			if err != nil {
				return nil, err
			}
			files = append(files, f)
		}
	}
	return files, nil
}

func mount(source, target, fstype string, flags uintptr, data string) error {
	if err := syscall.Mount(source, target, fstype, flags, data); err != nil {
		return &os.PathError{Op: "mount", Path: target, Err: err}
	}
	return nil
}

// sources holds what is mounted again at a new place, opened before
// something else covers it.
type sources map[string]int

func (s sources) open(path string) error {
	fd, err := syscall.Open(path, oPath|syscall.O_CLOEXEC, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: path, Err: err}
	}
	s[path] = fd
	return nil
}

func (s sources) bind(path, target string) error {
	return mount(fmt.Sprintf("/proc/self/fd/%d", s[path]), target, "", syscall.MS_BIND|syscall.MS_REC, "")
}

var devices = []string{"/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty"}

// mount changes what the new mount namespace shows. The agent cannot undo
// it: it has no capabilities here, and in a user namespace of its own the
// kernel keeps these mounts locked in place.
func (p *plan) mount() error {
	if err := mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, ""); err != nil {
		return err
	}
	src := sources{}
	for _, d := range slices.Concat(devices, p.Keep, p.Work) {
		if err := src.open(d); err != nil {
			return err
		}
	}
	for _, d := range p.Private {
		if d.Disk != "" {
			if err := src.open(d.Disk); err != nil {
				return err
			}
		}
	}
	if p.TTY != "" {
		if err := src.open(p.TTY); err != nil {
			return err
		}
	}
	const nosuid = syscall.MS_NOSUID | syscall.MS_NODEV
	if err := mount("proc", "/proc", "proc", nosuid|syscall.MS_NOEXEC, ""); err != nil {
		return err
	}
	if err := setReadOnly("/sys", true); err != nil {
		return err
	}
	if err := p.mountDev(src); err != nil {
		return err
	}
	for _, d := range p.Private {
		var err error
		if d.Disk != "" {
			err = src.bind(d.Disk, d.Path)
		} else {
			err = mount("tmpfs", d.Path, "tmpfs", nosuid, "mode=0755")
		}
		if err != nil {
			return err
		}
	}
	for at, target := range p.Links {
		if err := os.Symlink(target, at); err != nil {
			return err
		}
	}
	for _, d := range p.Keep {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		if err := src.bind(d, d); err != nil {
			return err
		}
	}
	for _, d := range p.Mkdirs {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	for _, d := range p.Pins {
		if err := mount(d, d, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
			return err
		}
	}
	for _, d := range p.Drives {
		if err := mount(d, d, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
			return err
		}
		if err := setReadOnly(d, true); err != nil {
			return err
		}
	}
	for _, d := range p.Work {
		if err := src.bind(d, d); err != nil {
			return err
		}
	}
	return p.mountHidden()
}

func (p *plan) mountDev(src sources) error {
	if err := mount("tmpfs", "/dev", "tmpfs", syscall.MS_NOSUID, "mode=0755,size=1m"); err != nil {
		return err
	}
	bind := func(path, target string) error {
		if err := os.WriteFile(target, nil, 0o600); err != nil {
			return err
		}
		return src.bind(path, target)
	}
	for _, d := range devices {
		if err := bind(d, d); err != nil {
			return err
		}
	}
	for _, d := range []string{"/dev/pts", "/dev/shm"} {
		if err := os.Mkdir(d, 0o755); err != nil { //nolint:gosec // as on any system
			return err
		}
	}
	if err := mount("devpts", "/dev/pts", "devpts", syscall.MS_NOSUID|syscall.MS_NOEXEC, "newinstance,ptmxmode=0666,mode=620"); err != nil {
		return err
	}
	if err := mount("tmpfs", "/dev/shm", "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV, "mode=1777"); err != nil {
		return err
	}
	for at, target := range map[string]string{"ptmx": "pts/ptmx", "fd": "/proc/self/fd", "stdin": "/proc/self/fd/0", "stdout": "/proc/self/fd/1", "stderr": "/proc/self/fd/2"} {
		if err := os.Symlink(target, "/dev/"+at); err != nil {
			return err
		}
	}
	if p.TTY != "" {
		// Programs that ask for the terminal's name find it here.
		return bind(p.TTY, "/dev/console")
	}
	return nil
}

// mountHidden covers what the agent must not see or change.
func (p *plan) mountHidden() error {
	slices.SortFunc(p.Hidden, func(a, b hiddenDir) int { return strings.Compare(a.Path, b.Path) })
	for _, h := range p.Hidden {
		if err := os.MkdirAll(h.Path, 0o700); err != nil { // only makes those in a private folder
			return err
		}
		if err := mount("tmpfs", h.Path, "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, "mode=0755"); err != nil {
			return err
		}
		for name, data := range h.Files {
			if err := os.WriteFile(filepath.Join(h.Path, name), data, 0o644); err != nil { //nolint:gosec // certificates, not keys
				return err
			}
		}
	}
	const blank = "/dev/.hidden"
	if err := os.WriteFile(blank, nil, 0); err != nil {
		return err
	}
	for _, s := range p.Sockets {
		err := mount(blank, s, "", syscall.MS_BIND, "")
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.EACCES) {
			continue // gone since, or out of this user's reach
		}
		if err != nil {
			return err
		}
	}
	if err := os.Remove(blank); err != nil {
		return err
	}
	for _, f := range p.ReadOnly {
		if err := mount(f, f, "", syscall.MS_BIND|syscall.MS_REC, ""); err != nil {
			return err
		}
		if err := setReadOnly(f, true); err != nil {
			return err
		}
	}
	for _, h := range p.Hidden {
		if err := setReadOnly(h.Path, false); err != nil {
			return err
		}
		if err := h.check(); err != nil {
			return err
		}
	}
	return nil
}

// check looks at a hidden folder the way the agent will.
func (h *hiddenDir) check() error {
	entries, err := os.ReadDir(h.Path)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if _, shown := h.Files[e.Name()]; !shown && !e.IsDir() {
			return fmt.Errorf("%s is still visible", filepath.Join(h.Path, e.Name()))
		}
	}
	return nil
}
