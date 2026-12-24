// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build (linux && (amd64 || arm64)) || darwin

package lock

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// startupFiles below the home folder run by themselves outside the lock,
// at the next login, shell or git command.
var startupFiles = []string{
	".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".bash_aliases", ".profile", ".pam_environment",
	".zshrc", ".zshenv", ".zprofile", ".zlogin", ".zlogout", ".xprofile", ".xinitrc", ".xsession", ".xsessionrc",
	".config/fish", ".config/autostart", ".config/systemd", ".config/environment.d", ".gitconfig", ".config/git", ".ssh",
}

// workedOn says whether the agent was started to work on a file that is
// otherwise read-only: in that folder itself, or in one that keeps the file
// for a symbolic link at its usual place, such as a repository of dotfiles.
// A folder further up, such as ~/.config, the home folder or / is no such
// choice. All paths are clean, realPath and cwd without symbolic links.
func workedOn(cwd, usual, realPath string) bool {
	return within(cwd, realPath) || within(realPath, cwd) && !within(usual, cwd)
}

// hideOwn hides KryptCode's own folders and makes sure that nothing private
// is left outside them. gone reports whether a path is out of the agent's
// sight already; hide hides a folder, except for the files given.
func hideOwn(o *Options, gone func(string) bool, hide func(dir string, files map[string][]byte) error) error {
	var hidden []string
	for i, d := range append([]string{o.Dir}, o.Hide...) {
		if _, err := os.Stat(d); i > 0 && errors.Is(err, os.ErrNotExist) {
			continue
		}
		realPath, err := resolve(d, gone)
		if err != nil {
			return err
		}
		if slices.Contains(hidden, realPath) {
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
		if err := hide(realPath, files); err != nil {
			return err
		}
		hidden = append(hidden, realPath)
	}
	for _, f := range o.Private {
		realPath, err := resolve(f, gone)
		if err != nil {
			return err
		}
		if !gone(realPath) {
			return fmt.Errorf("%s is private to KryptCode, but the lock can only hide it in a folder of its own. Move it into %s and change its path in the config", realPath, hidden[0])
		}
	}
	return nil
}

// resolve returns the real path of path, whose last part may not exist yet.
// It refuses a symbolic link that the agent could point elsewhere, because
// the next kryptcode run would follow it.
func resolve(path string, gone func(string) bool) (string, error) {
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
		if !gone(at) && writable(at) {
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

// within reports whether path is dir or lies in it. Both are clean.
func within(path, dir string) bool {
	return path == dir || dir == "/" || strings.HasPrefix(path, dir+"/")
}

func writable(dir string) bool {
	return syscall.Access(dir, 2) == nil // W_OK
}

// noFolders refuses a folder as a standard stream: the agent could reach
// everything in it.
func noFolders() error {
	for fd := range 3 {
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err == nil && st.Mode&syscall.S_IFMT == syscall.S_IFDIR {
			return fmt.Errorf("standard stream %d is a folder, through which the agent could leave the lock", fd)
		}
	}
	return nil
}
