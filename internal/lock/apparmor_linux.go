// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build amd64 || arm64

package lock

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

// On Ubuntu, a program may create user namespaces only if AppArmor has a
// profile for its path. The one that docs/HARDENING.md adds for kryptcode
// gives the same to everything that kryptcode starts, and to any program that
// is put in its place. CheckPlace and WithoutPathPermission take both back.

// pathPermission says whether this process has that permission because of
// where kryptcode is installed.
func pathPermission() bool {
	b, err := os.ReadFile("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
	if err != nil || strings.TrimSpace(string(b)) != "1" {
		return false
	}
	for _, f := range []string{"/proc/self/attr/apparmor/current", "/proc/self/attr/current"} {
		if b, err := os.ReadFile(f); err == nil {
			return ownProfile(string(b))
		}
	}
	return false
}

// ownProfile says whether label names a profile that restricts nothing. A
// program without a profile has the label unconfined, with nothing behind it.
func ownProfile(label string) bool {
	return strings.HasSuffix(strings.TrimRight(label, "\n\x00"), " (unconfined)")
}

// CheckPlace returns an error if programs of this user could put themselves
// in the place of kryptcode and get its permission.
func CheckPlace() error {
	if !pathPermission() {
		return nil
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if at := changeable(self); at != "" {
		return fmt.Errorf("this system's AppArmor profile for %s lets that program create user namespaces, and any program of yours could take its place, because you can change %s. Install kryptcode where only root can write, and change the profile: https://kryptcode.com/docs/hardening#ubuntu", self, at)
	}
	return nil
}

// changeable returns the first of path and the folders above it that this
// user can change, or could after a chmod.
func changeable(path string) string {
	for {
		var st syscall.Stat_t
		if err := syscall.Stat(path, &st); err != nil || int(st.Uid) == os.Getuid() || writable(path) {
			return path
		}
		if path == "/" {
			return ""
		}
		path = filepath.Dir(path)
	}
}

// WithoutPathPermission calls start, which starts an agent without the lock.
// The agent does not get the permission. If that cannot be done, warn is
// told why, and the agent starts with it.
func WithoutPathPermission(start func() error, warn func(error)) error {
	if !pathPermission() {
		return start()
	}
	res := make(chan error)
	go func() {
		// This thread, and what it forks, leaves the profile, so it is not
		// used again. It does not choose a profile for the agent: that would
		// skip one that the user has for the agent's own program.
		runtime.LockOSThread()
		err := os.WriteFile("/proc/thread-self/attr/apparmor/current", []byte("changeprofile unconfined"), 0)
		if err != nil {
			err = os.WriteFile("/proc/thread-self/attr/current", []byte("changeprofile unconfined"), 0)
		}
		if err != nil {
			warn(err)
		}
		res <- start()
	}()
	return <-res
}
