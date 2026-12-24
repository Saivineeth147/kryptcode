// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package lock

import (
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

// run does what the kernel does with a filter, for the instructions used.
func run(t *testing.T, f []syscall.SockFilter, arch, nr uint32, args ...uint64) uint32 {
	t.Helper()
	word := func(off uint32) uint32 {
		switch off {
		case offNumber:
			return nr
		case offArch:
			return arch
		}
		i := (off - 16) / 8
		if off%8 != 0 || int(i) >= len(args) {
			return 0
		}
		return uint32(args[i])
	}
	var acc uint32
	for pc := 0; pc < len(f); pc++ {
		switch in := f[pc]; in.Code {
		case bpfLoad:
			acc = word(in.K)
		case bpfAnd:
			acc &= in.K
		case bpfRet:
			return in.K
		case bpfEqual, bpfAtMin:
			if in.Code == bpfEqual && acc == in.K || in.Code == bpfAtMin && acc >= in.K {
				pc += int(in.Jt)
			} else {
				pc += int(in.Jf)
			}
		default:
			t.Fatalf("instruction %d: unexpected code %#x", pc, in.Code)
		}
	}
	t.Fatal("ran past the end")
	return 0
}

func TestFilter(t *testing.T) {
	const arch, byHandle = 7, 304
	f := filter(arch, byHandle)
	errno := func(e syscall.Errno) uint32 { return retErrno | uint32(e) }
	const high = 1 << 32 // bits the kernel ignores in these arguments
	for _, c := range []struct {
		name string
		arch uint32
		nr   uint32
		args []uint64
		want uint32
	}{
		{"getpid", arch, syscall.SYS_GETPID, nil, retAllow},
		{"another architecture", arch + 1, syscall.SYS_GETPID, nil, errno(syscall.ENOSYS)},
		{"x32", arch, x32Bit | syscall.SYS_GETPID, nil, errno(syscall.ENOSYS)},
		{"io_uring", arch, sysIOURingSetup, nil, errno(syscall.ENOSYS)},
		{"open by handle", arch, byHandle, nil, errno(syscall.EPERM)},
		{"TIOCSTI", arch, syscall.SYS_IOCTL, []uint64{0, tiocsti}, errno(syscall.EPERM)},
		{"TIOCSTI with high bits", arch, syscall.SYS_IOCTL, []uint64{0, high | tiocsti}, errno(syscall.EPERM)},
		{"TIOCLINUX", arch, syscall.SYS_IOCTL, []uint64{0, tioclinux}, errno(syscall.EPERM)},
		{"window size", arch, syscall.SYS_IOCTL, []uint64{tiocsti, syscall.TIOCGWINSZ}, retAllow},
		{"unix stream", arch, syscall.SYS_SOCKET, []uint64{syscall.AF_UNIX, syscall.SOCK_STREAM}, retAllow},
		{"unix stream with flags", arch, syscall.SYS_SOCKET, []uint64{syscall.AF_UNIX, syscall.SOCK_STREAM | syscall.SOCK_CLOEXEC | syscall.SOCK_NONBLOCK}, retAllow},
		{"unix seqpacket", arch, syscall.SYS_SOCKET, []uint64{syscall.AF_UNIX, syscall.SOCK_SEQPACKET | syscall.SOCK_CLOEXEC}, retAllow},
		{"unix datagram", arch, syscall.SYS_SOCKET, []uint64{syscall.AF_UNIX, syscall.SOCK_DGRAM}, errno(syscall.EPROTONOSUPPORT)},
		{"unix datagram with flags", arch, syscall.SYS_SOCKET, []uint64{syscall.AF_UNIX, syscall.SOCK_DGRAM | syscall.SOCK_CLOEXEC}, errno(syscall.EPROTONOSUPPORT)},
		{"unix datagram with high bits", arch, syscall.SYS_SOCKET, []uint64{high | syscall.AF_UNIX, high | syscall.SOCK_DGRAM}, errno(syscall.EPROTONOSUPPORT)},
		{"unix raw", arch, syscall.SYS_SOCKET, []uint64{syscall.AF_UNIX, syscall.SOCK_RAW}, errno(syscall.EPROTONOSUPPORT)},
		{"a pair", arch, syscall.SYS_SOCKETPAIR, []uint64{syscall.AF_UNIX, syscall.SOCK_STREAM | syscall.SOCK_CLOEXEC}, retAllow},
		{"a datagram pair", arch, syscall.SYS_SOCKETPAIR, []uint64{syscall.AF_UNIX, syscall.SOCK_DGRAM | syscall.SOCK_CLOEXEC}, errno(syscall.EPROTONOSUPPORT)},
		{"connect", arch, syscall.SYS_CONNECT, []uint64{3}, retAsk},
		{"listen", arch, syscall.SYS_LISTEN, []uint64{3}, retAsk},
		{"bind", arch, syscall.SYS_BIND, []uint64{3}, retAllow},
		{"UDP", arch, syscall.SYS_SOCKET, []uint64{syscall.AF_INET, syscall.SOCK_DGRAM}, retAllow},
		{"IPv4", arch, syscall.SYS_SOCKET, []uint64{syscall.AF_INET}, retAllow},
		{"IPv6", arch, syscall.SYS_SOCKET, []uint64{syscall.AF_INET6}, retAllow},
		{"netlink", arch, syscall.SYS_SOCKET, []uint64{syscall.AF_NETLINK}, retAllow},
		{"vsock", arch, syscall.SYS_SOCKET, []uint64{40}, errno(syscall.EAFNOSUPPORT)},
		{"vsock with high bits", arch, syscall.SYS_SOCKET, []uint64{high | 40}, errno(syscall.EAFNOSUPPORT)},
		{"packet", arch, syscall.SYS_SOCKET, []uint64{syscall.AF_PACKET}, errno(syscall.EAFNOSUPPORT)},
		{"family 0", arch, syscall.SYS_SOCKET, []uint64{0}, errno(syscall.EAFNOSUPPORT)},
	} {
		if got := run(t, f, c.arch, c.nr, c.args...); got != c.want {
			t.Errorf("%s: %#x, want %#x", c.name, got, c.want)
		}
	}
}

func TestBoundSockets(t *testing.T) {
	got := boundSockets([]byte(`Num       RefCount Protocol Flags    Type St Inode Path
0000000000000000: 00000002 00000000 00010000 0001 01 18733 /run/user/1000/bus
0000000000000000: 00000002 00000000 00010000 0001 01 18733 /run/user/1000/bus
0000000000000000: 00000002 00000000 00010000 0001 01 1 /home/u/a b
0000000000000000: 00000002 00000000 00010000 0001 01 2 @/tmp/.X11-unix/X0
0000000000000000: 00000002 00000000 00010000 0001 01 3 relative/path
0000000000000000: 00000003 00000000 00000000 0001 03 4
`))
	if want := []string{"/home/u/a b", "/run/user/1000/bus"}; !slices.Equal(got, want) {
		t.Fatalf("got %q", got)
	}
}

func TestKernelAtLeast(t *testing.T) {
	for r, want := range map[string]bool{
		"5.12.0": true, "5.11.22": false, "5.4.0-200-generic": false, "6.8.0-45-generic": true, "10.0": true,
		"6.6.87.2-microsoft-standard-WSL2": true, "5.12-rc1": true, "": false, "x.y": false, "6": false,
	} {
		if kernelAtLeast(r, 5, 12) != want {
			t.Errorf("%q: want %v", r, want)
		}
	}
}

func TestWithin(t *testing.T) {
	for _, c := range []struct {
		path, dir string
		want      bool
	}{{"/a/b", "/a", true}, {"/a", "/a", true}, {"/ab", "/a", false}, {"/a", "/a/b", false}, {"/a", "/", true}} {
		if within(c.path, c.dir) != c.want {
			t.Errorf("within(%q, %q) is not %v", c.path, c.dir, c.want)
		}
	}
}

// A folder can be reachable twice, as home folders are on Fedora's atomic
// desktops, where the root file system is mounted at /sysroot too.
func TestWindowsDrives(t *testing.T) {
	got := windowsDrives([]byte(`70 60 8:48 / / rw,relatime - ext4 /dev/sdd rw
71 70 0:40 / /mnt/c rw,noatime - 9p C:\134 rw,aname=drvfs;path=C:\;uid=0;gid=0,cache=0x5,access=client
72 70 0:41 / /mnt/My\040disk rw - 9p D:\134 rw,aname=drvfs;path=D:\
73 70 0:42 / /usr/lib/wsl/drivers ro - 9p drivers ro,aname=drivers;fmask=222
74 70 0:43 / /mnt/e rw - virtiofs drvfsaE rw
75 70 0:44 / /srv rw - virtiofs share rw
76 70 0:45 / /mnt/f rw shared:3 - drvfs F: rw
broken
`))
	if want := []string{"/mnt/c", "/mnt/My disk", "/mnt/e", "/mnt/f"}; !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}
}

func TestOtherPaths(t *testing.T) {
	top, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(top, "home", "u", "x y")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Stands in for a second mount: a link leads to the same folder.
	if err := os.Symlink(filepath.Join(top, "home"), filepath.Join(top, "second")); err != nil {
		t.Fatal(err)
	}
	info := "1 0 8:1 / / rw - ext4 /dev/sda rw\n" +
		"2 1 8:2 /homes " + top + "/home rw - ext4 /dev/sdb rw\n" +
		"3 1 8:2 /homes " + top + "/second rw - ext4 /dev/sdb rw\n" +
		"4 1 8:2 /other " + top + "/third rw - ext4 /dev/sdb rw\n" +
		"5 1 8:3 /homes " + top + "/second rw - ext4 /dev/sdc rw\n"
	got := otherPaths([]byte(info), dir)
	if want := []string{filepath.Join(top, "second", "u", "x y")}; !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got := unescape(`/a\040b\134c`); got != `/a b\c` {
		t.Fatalf("unescape: %q", got)
	}
}

func TestResolve(t *testing.T) {
	top, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(top, "real")
	if err := os.MkdirAll(filepath.Join(folder, "in"), 0o700); err != nil {
		t.Fatal(err)
	}
	for at, to := range map[string]string{"link": "real", "loop": "loop"} {
		if err := os.Symlink(to, filepath.Join(top, at)); err != nil {
			t.Fatal(err)
		}
	}
	p := &plan{}
	if got, err := resolve(filepath.Join(folder, "in", "..", "new"), p.gone); err != nil || got != filepath.Join(folder, "new") {
		t.Errorf("a file not there yet: %q, %v", got, err)
	}
	if _, err := resolve(filepath.Join(top, "none", "new"), p.gone); err == nil {
		t.Error("a folder that is not there was accepted")
	}
	if os.Geteuid() != 0 {
		if got, err := resolve(filepath.Join(top, "link", "in"), p.gone); err == nil {
			t.Errorf("a link the agent can change was followed to %q", got)
		}
	}
	// In a hidden folder the agent cannot change it.
	p.Hidden = []hiddenDir{{Path: top}}
	if got, err := resolve(filepath.Join(top, "link", "in"), p.gone); err != nil || got != filepath.Join(folder, "in") {
		t.Errorf("a link in a hidden folder: %q, %v", got, err)
	}
	if _, err := resolve(filepath.Join(top, "loop"), p.gone); err == nil {
		t.Error("a loop was accepted")
	}
}

func TestOfWindows(t *testing.T) {
	drive, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for dir, want := range map[string]bool{
		".": true, "Users": true, "Users/Zoë": true, "Users/Zoë/Documents": true, "Users/Zoë/OneDrive - Work": true, "Users/Zoë/OneDrive - Work/Documents": true,
		"Users/Zoë/AppData": true, "Users/Zoë/AppData/Roaming/npm": true, "Users/Zoë/AppData/Local/Temp": true, "Users/Zoë/AppData/Local/Temp/proj": false,
		"Users/Zoë/Documents/WindowsPowerShell": true, "Users/Zoë/Documents/PowerShell/Modules": true, "Windows/System32": true, "Program Files (x86)/x": true, "ProgramData/x": true,
		"Users/Zoë/Documents/proj": false, "Users/Zoë/proj": false, "Users/Zoë/source/repos": false, "src": false, "src/Windows": false, "src/Users/x": false,
	} {
		if err := os.MkdirAll(filepath.Join(drive, dir), 0o700); err != nil {
			t.Fatal(err)
		}
		if got := ofWindows(filepath.Join(drive, dir), drive); got != want {
			t.Errorf("%s: %v", dir, got)
		}
	}
}

func TestWorkedOn(t *testing.T) {
	for _, c := range []struct {
		cwd, usual, realPath string
		want                 bool
	}{
		{"/home/a/proj", "/home/a/.bashrc", "/home/a/.bashrc", false},
		{"/home/a", "/home/a/.bashrc", "/home/a/.bashrc", false},
		{"/home/a", "/home/a/.bashrc", "/home/a/dotfiles/bashrc", false},
		{"/home", "/home/a/.bashrc", "/home/a/.bashrc", false},
		{"/", "/home/a/.bashrc", "/home/a/.bashrc", false},
		{"/home/a/.config", "/home/a/.config/fish", "/home/a/.config/fish", false},
		{"/home/a/.config/fish", "/home/a/.config/fish", "/home/a/.config/fish", true},
		{"/home/a/.config/fish/functions", "/home/a/.config/fish", "/home/a/.config/fish", true},
		{"/home/a/dotfiles", "/home/a/.bashrc", "/home/a/dotfiles/bashrc", true},
	} {
		if got := workedOn(c.cwd, c.usual, c.realPath); got != c.want {
			t.Errorf("%v: %v", c, got)
		}
	}
}
