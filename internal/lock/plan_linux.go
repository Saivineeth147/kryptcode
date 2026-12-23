// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package lock

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// plan is what the setup step has to do, worked out beforehand by exec,
// which still sees the whole system. All paths are real: absolute, and
// without symbolic links.
type plan struct {
	Ports    []int             `json:"ports"`     // to listen on inside, in the order of the relay's targets
	Private  []privateDir      `json:"private"`   // folders replaced by an empty one
	Keep     []string          `json:"keep"`      // folders below those that stay
	Links    map[string]string `json:"links"`     // symbolic links to make again in /run
	Mkdirs   []string          `json:"mkdirs"`    // folders to make, for variables that name them
	TTY      string            `json:"tty"`       // the terminal, if there is one
	Pins     []string          `json:"pins"`      // folders that must not be renamed
	Hidden   []hiddenDir       `json:"hidden"`    // folders that look empty
	Sockets  []string          `json:"sockets"`   // sockets of programs outside
	ReadOnly []string          `json:"read_only"` // files and folders that cannot be changed
	Dir      string            `json:"dir"`       // working directory
}

type privateDir struct {
	Path string `json:"path"`
	Disk string `json:"disk"` // folder to use for it; empty: in memory
}

type hiddenDir struct {
	Path  string            `json:"path"`
	Files map[string][]byte `json:"files"`
}

// socketDirs are folders below the home folder where programs that can act
// for the user outside the lock put their sockets, perhaps only later: tools
// that run containers, 1Password and its command line, Codex.
var socketDirs = []string{
	".docker/run", ".docker/desktop", ".colima", ".lima", ".rd", ".1password", ".config/op", ".op", ".codex/app-server-control",
}

// startupFiles below the home folder run by themselves outside the lock,
// at the next login, shell or git command.
var startupFiles = []string{
	".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".bash_aliases", ".profile", ".pam_environment",
	".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout", ".xprofile", ".xinitrc", ".xsession", ".xsessionrc",
	".config/fish", ".config/autostart", ".config/systemd", ".config/environment.d", ".gitconfig", ".config/git", ".ssh",
}

// makePlan works out the plan. scratch is an empty folder on disk for the
// agent's temporary files.
func makePlan(o *Options, cwd, scratch string) (*plan, error) {
	p := &plan{Dir: cwd, Links: map[string]string{}}
	realCwd, err := filepath.EvalSymlinks(cwd)
	if err != nil {
		return nil, err
	}
	home, err := filepath.EvalSymlinks(o.Home)
	if err != nil || o.Home == "" {
		return nil, fmt.Errorf("the lock needs to know your home folder: %q does not exist", o.Home)
	}
	if err := p.private(scratch); err != nil {
		return nil, err
	}
	for _, d := range []string{home, realCwd} {
		if err := p.keep(d); err != nil {
			return nil, err
		}
	}
	if err := p.hideOwn(o, home, realCwd); err != nil {
		return nil, err
	}
	var dirs []string
	for _, d := range socketDirs {
		dirs = append(dirs, filepath.Join(home, d))
	}
	if d := os.Getenv("CODEX_HOME"); filepath.IsAbs(d) {
		dirs = append(dirs, filepath.Join(d, "app-server-control"))
	}
	for _, d := range dirs {
		if realPath, err := filepath.EvalSymlinks(d); err == nil {
			if err := p.hide(realPath, nil, home, realCwd); err != nil {
				return nil, err
			}
		}
	}
	list, err := os.ReadFile("/proc/net/unix")
	if err != nil {
		return nil, fmt.Errorf("cannot list the sockets of other programs: %w", err)
	}
	for _, s := range boundSockets(list) {
		realPath, err := filepath.EvalSymlinks(s)
		if err != nil || p.gone(realPath) || slices.Contains(p.Sockets, realPath) {
			continue
		}
		if st, err := os.Lstat(realPath); err == nil && st.Mode()&os.ModeSocket != 0 {
			p.Sockets = append(p.Sockets, realPath)
		}
	}
	p.readOnly(home, realCwd)
	for fd := range 3 {
		if t, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd)); err == nil && (strings.HasPrefix(t, "/dev/pts/") || strings.HasPrefix(t, "/dev/tty")) {
			p.TTY = t
			break
		}
	}
	return p, nil
}

// private lists the folders where programs outside put sockets and other
// things meant for each other. The agent gets its own.
func (p *plan) private(scratch string) error {
	for _, d := range []struct{ path, disk string }{{"/run", ""}, {"/var/run", ""}, {"/tmp", "tmp"}, {"/var/tmp", "vartmp"}} {
		realPath, err := filepath.EvalSymlinks(d.path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if slices.ContainsFunc(p.Private, func(x privateDir) bool { return within(realPath, x.Path) }) {
			continue // for example /var/run, a link to /run
		}
		pd := privateDir{Path: realPath}
		if d.disk != "" {
			pd.Disk = filepath.Join(scratch, d.disk)
			if err := os.Mkdir(pd.Disk, 0o700); err != nil {
				return err
			}
			if err := os.Chmod(pd.Disk, 0o777|os.ModeSticky); err != nil { //nolint:gosec // looks like any /tmp; the folder above is private
				return err
			}
		}
		p.Private = append(p.Private, pd)
	}
	// Some systems find their programs through links in /run.
	const run = "/run"
	entries, err := os.ReadDir(run)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Type()&os.ModeSymlink != 0 {
			at := filepath.Join(run, e.Name())
			if t, err := os.Readlink(at); err == nil {
				p.Links[at] = t
			}
		}
	}
	for _, k := range []string{"TMPDIR", "XDG_RUNTIME_DIR"} {
		if v := os.Getenv(k); filepath.IsAbs(v) && p.inPrivate(filepath.Clean(v)) {
			p.Mkdirs = append(p.Mkdirs, filepath.Clean(v))
		}
	}
	return nil
}

func (p *plan) inPrivate(path string) bool {
	return within(path, "/dev") || slices.ContainsFunc(p.Private, func(d privateDir) bool { return within(path, d.Path) })
}

func (p *plan) kept(path string) bool {
	return slices.ContainsFunc(p.Keep, func(k string) bool { return within(path, k) })
}

// gone reports whether path is out of the agent's sight.
func (p *plan) gone(path string) bool {
	return p.inPrivate(path) && !p.kept(path) || slices.ContainsFunc(p.Hidden, func(h hiddenDir) bool { return within(path, h.Path) })
}

// keep keeps a folder that lies in a private one: the project, if it is
// somewhere below /tmp, or a home folder there.
func (p *plan) keep(dir string) error {
	if !p.inPrivate(dir) || p.kept(dir) {
		return nil
	}
	for _, d := range p.Private {
		if !within(dir, d.Path) || d.Disk == "" && !within(dir, "/run/media") {
			continue
		}
		rel, err := filepath.Rel(d.Path, dir)
		if err != nil || rel == "." {
			break
		}
		// Keep the outermost folder: the project may start above dir.
		first, _, _ := strings.Cut(rel, "/")
		if d.Disk == "" {
			first = rel
		}
		p.Keep = append(p.Keep, filepath.Join(d.Path, first))
		return nil
	}
	return fmt.Errorf("inside the lock, %s is replaced by an empty folder, so the agent cannot work there. Start it from your project's folder", dir)
}

// hideOwn hides KryptCode's own folders and makes sure that nothing private
// is left outside them.
func (p *plan) hideOwn(o *Options, home, cwd string) error {
	for i, d := range append([]string{o.Dir}, o.Hide...) {
		if _, err := os.Stat(d); i > 0 && errors.Is(err, os.ErrNotExist) {
			continue
		}
		realPath, err := p.resolve(d)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(p.Hidden, func(h hiddenDir) bool { return h.Path == realPath }) {
			continue
		}
		files := map[string][]byte{}
		if i == 0 {
			for _, name := range o.Show {
				b, err := os.ReadFile(filepath.Join(d, name))
				if err != nil {
					return err
				}
				files[name] = b
			}
		}
		if err := noHardLinks(realPath, files); err != nil {
			return err
		}
		if err := p.hide(realPath, files, home, cwd); err != nil {
			return err
		}
	}
	for _, f := range o.Private {
		realPath, err := p.resolve(f)
		if err != nil {
			return err
		}
		if !p.gone(realPath) {
			return fmt.Errorf("%s is private to KryptCode, but the lock can only hide it in a folder of its own. Move it into %s and change its path in the config", realPath, p.Hidden[0].Path)
		}
	}
	return nil
}

// hide hides dir, wherever else it is mounted too, and keeps the folders
// above it from being renamed, which would leave the way free for another
// folder in its place.
func (p *plan) hide(dir string, files map[string][]byte, home, cwd string) error {
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return err
	}
	for _, d := range append([]string{dir}, otherPaths(mounts, dir)...) {
		for _, need := range []string{home, cwd} {
			if within(need, d) {
				return fmt.Errorf("the lock has to hide %s, but %s is in it. Work in another folder, or keep the KryptCode config in a folder of its own", d, need)
			}
		}
		if p.gone(d) && len(files) == 0 {
			continue
		}
		p.Hidden = append(p.Hidden, hiddenDir{d, files})
		p.pinAbove(d)
	}
	return nil
}

// pinAbove pins every folder above path that this user could rename.
func (p *plan) pinAbove(path string) {
	var pins []string
	for d := filepath.Dir(path); d != "/"; d = filepath.Dir(d) {
		if !p.gone(d) && !slices.Contains(p.Keep, d) && !slices.Contains(p.Pins, d) && writable(filepath.Dir(d)) {
			pins = append(pins, d)
		}
	}
	p.Pins = append(p.Pins, pins...)
	slices.Sort(p.Pins) // a folder comes before those in it
}

// readOnly protects the kryptcode program, which gets the real secrets the
// next time it runs, and files that run by themselves. This is a second line
// against what an agent leaves behind; it cannot cover every such file.
func (p *plan) readOnly(home, cwd string) {
	var paths []string
	if exe, err := os.Executable(); err == nil {
		paths = append(paths, exe)
	}
	for _, f := range startupFiles {
		paths = append(paths, filepath.Join(home, f))
	}
	for _, f := range paths {
		realPath, err := filepath.EvalSymlinks(f)
		if err != nil || p.gone(realPath) || slices.Contains(p.ReadOnly, realPath) {
			continue
		}
		if within(cwd, realPath) || cwd != home && within(realPath, cwd) {
			continue // it is what the agent was started to work on
		}
		p.ReadOnly = append(p.ReadOnly, realPath)
		p.pinAbove(realPath)
	}
}

// resolve returns the real path of path, whose last part may not exist yet.
// It refuses a symbolic link that the agent could point elsewhere, because
// the next kryptcode run would follow it.
func (p *plan) resolve(path string) (string, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	parts := strings.Split(path[1:], "/")
	at := "/"
	for links := 0; len(parts) > 0; {
		part := parts[0]
		parts = parts[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			at = filepath.Dir(at)
			continue
		}
		next := filepath.Join(at, part)
		st, err := os.Lstat(next)
		if errors.Is(err, os.ErrNotExist) && len(parts) == 0 {
			return next, nil
		}
		if err != nil {
			return "", err
		}
		if st.Mode()&os.ModeSymlink == 0 {
			at = next
			continue
		}
		if !p.gone(at) && writable(at) {
			return "", fmt.Errorf("%s is a symbolic link that the agent could change. Put the real folder there, or name the real path with --config", next)
		}
		links++
		if links > 40 {
			return "", fmt.Errorf("%s: too many symbolic links", path)
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(target) {
			at = "/"
		}
		parts = append(strings.Split(target, "/"), parts...)
	}
	return at, nil
}

// noHardLinks refuses files that also exist under another name, which would
// stay readable there.
func noHardLinks(dir string, except map[string][]byte) error {
	return filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !e.Type().IsRegular() {
			return nil
		}
		if rel, err := filepath.Rel(dir, path); err == nil {
			if _, shown := except[rel]; shown {
				return nil
			}
		}
		info, err := e.Info()
		if errors.Is(err, os.ErrNotExist) {
			return nil // a temporary file of a running gateway
		}
		if err != nil {
			return err
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
			return fmt.Errorf("%s has a second name somewhere else (a hard link), which the lock cannot hide. Replace it with a copy: cp FILE FILE.new && mv FILE.new FILE", path)
		}
		return nil
	})
}

// otherPaths returns the other places where dir can be reached because its
// file system, or a part of it, is mounted more than once.
func otherPaths(mountinfo []byte, dir string) []string {
	type mount struct{ dev, root, at string }
	var all []mount
	var home mount
	sc := bufio.NewScanner(bytes.NewReader(mountinfo))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 5 {
			continue
		}
		m := mount{f[2], unescape(f[3]), unescape(f[4])}
		all = append(all, m)
		if within(dir, m.at) && len(m.at) >= len(home.at) {
			home = m // the innermost; of two at one place, the later one is on top
		}
	}
	rel, err := filepath.Rel(home.at, dir)
	if err != nil {
		return nil
	}
	inFS := filepath.Join(home.root, rel)
	want, err := os.Stat(dir) //nolint:gosec // the config folder
	if err != nil {
		return nil
	}
	var out []string
	for _, m := range all {
		if m.dev != home.dev || !within(inFS, m.root) {
			continue
		}
		sub, err := filepath.Rel(m.root, inFS)
		if err != nil {
			continue
		}
		other := filepath.Join(m.at, sub)
		if other == dir || slices.Contains(out, other) {
			continue
		}
		if st, err := os.Stat(other); err == nil && os.SameFile(st, want) {
			out = append(out, other)
		}
	}
	return out
}

// unescape undoes the octal escapes of /proc/self/mountinfo.
func unescape(s string) string {
	for _, c := range []string{" ", "\t", "\n", "\\"} {
		s = strings.ReplaceAll(s, fmt.Sprintf("\\%03o", c[0]), c)
	}
	return s
}

// boundSockets returns the paths in /proc/net/unix that a program can
// connect or send to.
func boundSockets(list []byte) []string {
	var out []string
	for line := range strings.Lines(string(list)) {
		// The columns are padded, so take the path from the first slash.
		_, path, ok := strings.Cut(line, " /")
		if !ok {
			continue
		}
		out = append(out, "/"+strings.TrimRight(path, "\n"))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// within reports whether path is dir or lies in it. Both are clean.
func within(path, dir string) bool {
	return path == dir || dir == "/" || strings.HasPrefix(path, dir+"/")
}

func writable(dir string) bool {
	return syscall.Access(dir, 2) == nil // W_OK
}

// visibleEnv changes PATH entries that lie in a private folder, but are
// links to one that does not, as version managers make them.
func (p *plan) visibleEnv(env []string) []string {
	out := slices.Clone(env)
	for i, kv := range out {
		v, ok := strings.CutPrefix(kv, "PATH=")
		if !ok {
			continue
		}
		dirs := filepath.SplitList(v)
		for j, d := range dirs {
			if realPath, err := filepath.EvalSymlinks(d); err == nil && p.gone(filepath.Clean(d)) && !p.gone(realPath) {
				dirs[j] = realPath
			}
		}
		out[i] = "PATH=" + strings.Join(dirs, string(os.PathListSeparator))
	}
	return out
}

// program finds the command to start, as it can be reached inside.
func (p *plan) program(name string) (string, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		return "", err
	}
	if path, err = filepath.Abs(path); err != nil {
		return "", err
	}
	if p.gone(path) {
		realPath, err := filepath.EvalSymlinks(path)
		if err != nil {
			return "", err
		}
		if p.gone(realPath) {
			return "", fmt.Errorf("%s is in a folder that the lock hides. Install it somewhere else, for example in ~/.local/bin", path)
		}
		return realPath, nil
	}
	return path, nil
}

// kernelAtLeast compares a release such as 6.8.0-45-generic.
func kernelAtLeast(release string, major, minor int) bool {
	a, rest, _ := strings.Cut(release, ".")
	b := rest
	if i := strings.IndexFunc(rest, func(c rune) bool { return c < '0' || c > '9' }); i >= 0 {
		b = rest[:i]
	}
	x, err1 := strconv.Atoi(a)
	y, err2 := strconv.Atoi(b)
	return err1 == nil && err2 == nil && (x > major || x == major && y >= minor)
}
