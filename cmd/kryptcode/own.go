// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/Saivineeth147/kryptcode/internal/fsutil"
)

// On Windows a new folder outside the user's own, such as C:\kryptcode, lets
// every account of the PC read and change what is in it. KryptCode makes its
// files and folders private, but older versions did not, and a folder may have
// been there before. So the commands look at KryptCode's own files and take
// the rights of others away. On macOS and Linux nothing here does anything:
// the files have been private there from the start.

// ownFile is a file or folder of KryptCode's.
type ownFile struct {
	path   string
	public bool // others may read it, but not change it
	log    bool
}

// ownFiles lists what KryptCode keeps in dir. more is a file name there that
// the config decides. alone tells whether nothing else is in it.
func ownFiles(dir, more string) (files []ownFile, alone bool) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, false
	}
	alone = filepath.Dir(dir) != dir // never the top of a drive
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		switch name := strings.ToLower(e.Name()); {
		case name == "ca.pem", name == "ca-bundle.pem":
			files = append(files, ownFile{path: p, public: true})
		case name == "audit.jsonl":
			files = append(files, ownFile{path: p, log: true})
		case name == "ca-key.pem", strings.EqualFold(name, more):
			files = append(files, ownFile{path: p})
		case e.IsDir() && slices.Contains([]string{"agents", "curl", "grants"}, name):
			files = append(files, ownFile{path: p, public: name == "curl"})
			in, _ := os.ReadDir(p)
			for _, f := range in {
				if !f.IsDir() {
					files = append(files, ownFile{path: filepath.Join(p, f.Name()), public: name == "curl"})
				}
			}
		case strings.HasPrefix(name, ".tmp-"):
		default:
			alone = false
		}
	}
	return files, alone
}

// open says who else can use f, as far as that is not for the user to decide.
func (f ownFile) open() string {
	everybody, named, err := fsutil.Exposed(f.path, f.public)
	switch {
	case err != nil:
		return ""
	case everybody == "" || named == "":
		if f.log {
			return everybody // a program that collects logs may have been let in
		}
		return everybody + named
	}
	return everybody + ", " + named
}

// closeOwn takes the rights of other accounts to KryptCode's files in dir
// away, and to dir itself when it holds nothing else. Unless all is set, it
// only touches what belongs to this account: an agent's sandbox can run as
// another one, and must not lock the user out. It returns what stays open.
func closeOwn(dir, more string, all bool) (left []ownFile) {
	if runtime.GOOS != "windows" {
		return nil
	}
	files, alone := ownFiles(dir, more)
	if alone {
		files = append([]ownFile{{path: dir}}, files...) // first: it passes its rights on
	}
	var who []string
	closedDir := false
	for _, f := range files {
		others := f.open()
		// What was open to all through its folder has to stay readable.
		if others == "" && (!closedDir || !f.public) {
			continue
		}
		if !all && !fsutil.Mine(f.path) {
			continue
		}
		if err := fsutil.Close(f.path, f.public); err != nil {
			left = append(left, f)
			continue
		}
		closedDir = closedDir || f.path == dir
		for _, name := range strings.Split(others, ", ") {
			if name != "" && !slices.Contains(who, name) {
				who = append(who, name)
			}
		}
	}
	if len(who) > 0 {
		fmt.Fprintf(os.Stderr, "kryptcode: others on this PC (%s) could open KryptCode's files in %s. Now only you can. If you share this PC, stop kryptcode run, delete ca.pem, ca-key.pem and the agents folder there, run kryptcode init, sign in again to each provider, check the config, and replace the keys that were in this folder. Details: https://kryptcode.com/docs/troubleshooting#file-rights\n",
			strings.Join(who, ", "), dir)
	}
	return left
}

// closeAll is closeOwn for init and run, which must not go on with files that
// others can read or change.
func closeAll(dir, more string) error {
	if runtime.GOOS != "windows" {
		return nil
	}
	for _, f := range closeOwn(dir, more, true) {
		return fmt.Errorf("%s can be opened by others on this PC (%s), and its rights cannot be changed from this account. Use a new folder in your user folder, or let an administrator run: icacls \"%s\" /reset", f.path, f.open(), f.path)
	}
	if bad := fsutil.BadPlace(dir); bad != "" {
		fmt.Fprintln(os.Stderr, "kryptcode:", bad)
	}
	if others := (ownFile{path: dir}).open(); others != "" { // it holds other files too
		fmt.Fprintf(os.Stderr, "kryptcode: others on this PC (%s) can change the folder %s, and so swap KryptCode's files in it. It holds other files too, so its rights stay as they are. To let only yourself into the folder and the files KryptCode made, run in PowerShell: icacls \"%s\" /inheritance:r /grant:r \"${env:USERNAME}:(OI)(CI)F\"\n", others, dir, dir)
	}
	return nil
}

func sameFolder(a, b string) bool {
	x, xerr := os.Stat(a)
	y, yerr := os.Stat(b)
	return xerr == nil && yerr == nil && os.SameFile(x, y)
}
