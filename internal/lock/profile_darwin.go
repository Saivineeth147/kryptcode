// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package lock

import (
	"bytes"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// machServices are the only system services the agent can talk to. Each
// answers questions about this machine and does nothing for the caller
// outside the lock. Left out on purpose, because each could act for the
// agent or fetch something over the network: launchd's job services, Launch
// Services (open), Apple events, the keychain (SecurityServer, securityd),
// trustd, nsurlsessiond, the pasteboard, Spotlight, cfprefsd, disk images.
var machServices = []string{
	"com.apple.system.opendirectoryd.libinfo",    // user and group names
	"com.apple.system.opendirectoryd.membership", // group membership
	"com.apple.system.notification_center",       // time zone changes and the like
	"com.apple.system.logger",
	"com.apple.logd",
	"com.apple.bsd.dirhelper",               // the user's temporary folder
	"com.apple.FSEvents",                    // file watchers
	"com.apple.SystemConfiguration.configd", // network settings, read-only for ordinary users
	"com.apple.PowerManagement.control",     // caffeinate
	"com.apple.SystemConfiguration.DNSConfiguration",
}

// hiddenHome are folders below the home folder that hold sign-ins of
// programs that keep secrets, among them perhaps KryptCode's own.
var hiddenHome = []string{
	"Library/Keychains", "Library/Group Containers/2BUA8C4S2C.com.1password", ".1password", ".config/op", ".op",
}

// startupHome are further places below the home folder whose files macOS
// runs by itself.
var startupHome = []string{
	"Library/LaunchAgents", "Library/Services", "Library/Spotlight", "Library/QuickLook", "Library/Application Scripts",
	"Library/Input Methods", "Library/Screen Savers", "Library/PreferencePanes",
}

// profile is what the agent may and may not do. All paths are real, and
// written as the file system has them, because the sandbox compares names.
type profile struct {
	hidden   []string // no access at all
	shown    []string // files in a hidden folder that can be read
	readOnly []string
	pins     []string // folders that cannot be renamed
	settings []string // folders of all programs' settings
	tty      string
	gateway  int
	ports    []int
}

func makeProfile(o *Options, cwd string) (*profile, error) {
	home, err := realName(o.Home)
	if st, serr := os.Stat(o.Home); err != nil || serr != nil || !st.IsDir() {
		return nil, fmt.Errorf("the lock needs to know your home folder: %q does not exist", o.Home)
	}
	if cwd, err = realName(cwd); err != nil {
		return nil, err
	}
	p := &profile{}
	hide := func(dir string, files map[string][]byte) error {
		dir, err := realName(dir)
		if err != nil {
			return err
		}
		for _, need := range []string{home, cwd} {
			if within(need, dir) {
				return fmt.Errorf("the lock has to hide %s, but %s is in it. Work in another folder, or keep the KryptCode config in a folder of its own", dir, need)
			}
		}
		for name := range files {
			p.shown = append(p.shown, filepath.Join(dir, name))
		}
		slices.Sort(p.shown)
		p.hidden = append(p.hidden, dir)
		p.pinAbove(dir)
		return nil
	}
	if err := hideOwn(o, p.gone, hide); err != nil {
		return nil, err
	}
	homes := []string{home}
	// macOS's own programs go by the account, whatever HOME says.
	if u, err := user.Current(); err == nil {
		if d, err := realName(u.HomeDir); err == nil && d != home {
			homes = append(homes, d)
		}
	}
	for _, home := range homes {
		for _, d := range hiddenHome {
			// Hidden even where they do not exist yet.
			d, err := realName(filepath.Join(home, d))
			if err != nil {
				return nil, err
			}
			if !within(home, d) && !within(cwd, d) {
				p.hidden = append(p.hidden, d)
				p.pinAbove(d)
			}
		}
	}
	for _, home := range homes {
		p.protect(home, cwd)
		d, err := realName(filepath.Join(home, "Library/Preferences"))
		if err != nil {
			return nil, err
		}
		p.settings = append(p.settings, d)
		p.pinAbove(d)
	}
	for fd := range uintptr(3) {
		if name, err := fdName(fd); err == nil && strings.HasPrefix(name, "/dev/tty") {
			p.tty = name
			break
		}
	}
	return p, nil
}

// gone reports whether path is out of the agent's sight.
func (p *profile) gone(path string) bool {
	if r, err := realName(path); err == nil {
		path = r
	}
	return slices.ContainsFunc(p.hidden, func(h string) bool { return within(path, h) })
}

func (p *profile) pinAbove(path string) {
	for d := filepath.Dir(path); d != "/"; d = filepath.Dir(d) {
		if !slices.Contains(p.pins, d) {
			p.pins = append(p.pins, d)
		}
	}
	slices.Sort(p.pins)
}

// protect makes the kryptcode program, which gets the real secrets the next
// time it runs, and files that run by themselves read-only. This is a second
// line against what an agent leaves behind; it cannot cover every such file.
func (p *profile) protect(home, cwd string) {
	var paths []string
	if exe, err := os.Executable(); err == nil {
		paths = append(paths, exe)
	}
	for _, f := range slices.Concat(startupFiles, startupHome) {
		paths = append(paths, filepath.Join(home, f))
	}
	for _, f := range paths {
		if r, err := realName(f); err == nil {
			f = r
		}
		if p.gone(f) || within(cwd, f) || cwd != home && within(f, cwd) || slices.Contains(p.readOnly, f) {
			continue // hidden, or what the agent was started to work on
		}
		p.readOnly = append(p.readOnly, f)
		p.pinAbove(f)
	}
}

// args returns the profile in the sandbox's own language, and the arguments
// of sandbox-exec that fill in its names. The last rule that fits counts.
func (p *profile) args() []string {
	var b strings.Builder
	var params []string
	rule := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	// Paths go in as parameters, so that no character in one can mean
	// something in the profile.
	path := func(kind, s string) string {
		name := kind + strconv.Itoa(len(params))
		params = append(params, "-D", name+"="+s)
		return "(param \"" + name + "\")"
	}
	rule("(version 1)")
	rule("(deny default)")

	// Programs. Those that change user (setuid), such as sudo, are not among
	// them: that would need a rule of its own.
	rule("(allow process-exec* process-fork)")
	rule("(allow signal process-info* (target same-sandbox))")
	rule("(allow sysctl-read)")
	rule("(allow ipc-posix-sem ipc-posix-shm)")
	rule("(allow user-preference-read iokit-get-properties)")
	for _, s := range machServices {
		rule("(allow mach-lookup (global-name %q))", s)
	}

	// Network: no Unix sockets, no name lookups, one port.
	rule("(allow network-outbound (remote tcp \"localhost:%d\"))", p.gateway)
	for _, port := range p.ports {
		rule("(allow network-outbound (remote tcp \"localhost:%d\"))", port)
		rule("(allow network-bind network-inbound (local tcp \"localhost:%d\"))", port)
	}

	// Files.
	rule("(allow file-read* file-write* file-map-executable)")
	rule("(deny file-write-setugid)")
	for _, d := range []string{"/net", "/Network", "/System/Volumes/Data/net", "/System/Volumes/Data/Network"} {
		rule("(deny %s (subpath %q))", allFile, d) // looking there can mount a server's disk
	}
	rule("(deny %s (subpath \"/dev\"))", allFile)
	rule("(allow file-read-metadata (subpath \"/dev\"))")
	rule("(allow file-read* (literal \"/dev\") (literal \"/dev/random\") (literal \"/dev/urandom\") (literal \"/dev/autofs_nowait\"))")
	rule("(allow file-read* file-write* file-ioctl (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/tty\") (literal \"/dev/ptmx\") (literal \"/dev/dtracehelper\") (literal \"/dev/stdin\") (literal \"/dev/stdout\") (literal \"/dev/stderr\") (subpath \"/dev/fd\"))")
	// The terminals the agent opens itself, and the one it runs in. Not the
	// others: what is written to one could be typed back as a command.
	rule("(allow pseudo-tty)")
	rule("(allow file-read* file-write* file-ioctl (require-all (regex #\"^/dev/ttys[0-9]+$\") (extension \"com.apple.sandbox.pty\")))")
	if p.tty != "" {
		rule("(allow file-read* file-write* file-ioctl (literal %s))", path("TTY", p.tty))
	}
	rule("(deny file-ioctl (ioctl-command %d))", tiocsti)
	for _, d := range p.readOnly {
		rule("(deny file-write* file-link (subpath %s))", path("READONLY", d))
	}
	// Settings can name programs to run, Terminal's for example.
	for _, d := range p.settings {
		rule("(deny file-write* file-link (require-all (subpath %s) (regex #\"[.]plist[^/]*$\")))", path("SETTINGS", d))
	}
	for _, d := range p.pins {
		rule("(deny file-write-unlink file-clone (literal %s))", path("PIN", d))
	}
	for _, d := range p.hidden {
		rule("(deny %s process-exec* (subpath %s))", allFile, path("HIDDEN", d))
	}
	for _, f := range p.shown {
		rule("(allow file-read* (literal %s))", path("SHOWN", f))
		rule("(allow file-read-metadata (literal %s))", path("FOLDER", filepath.Dir(f)))
	}
	return append([]string{"-p", b.String()}, params...)
}

// allFile names every kind of access to files. The short form file* does not
// do: a rule for file-read* counts before one for file*, wherever it stands.
const allFile = "file-read* file-write* file-map-executable file-ioctl file-link file-clone"

// tiocsti is the request that types into a terminal, whose shell would run
// it after the agent has ended: _IOW('t', 114, char).
const tiocsti = 0x80017472

// realName returns the one name the file system has for path: absolute,
// without symbolic links, and in the letter case it was created with.
func realName(path string) (string, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		// A program can be executable and not readable; a name that does not
		// exist yet has only its folder.
		dir, base := filepath.Split(filepath.Clean(path))
		if base == "" || dir == "" || path == dir {
			return "", err
		}
		real, derr := realName(dir)
		if derr != nil {
			return "", err
		}
		return filepath.Join(real, base), nil
	}
	defer syscall.Close(fd) //nolint:errcheck // only read
	return fdName(uintptr(fd))
}

func fdName(fd uintptr) (string, error) {
	var buf [1024]byte
	if _, _, e := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETPATH, uintptr(unsafe.Pointer(&buf))); e != 0 { //nolint:gosec // the call fills buf
		return "", e
	}
	name, _, _ := bytes.Cut(buf[:], []byte{0})
	return string(name), nil
}
