// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package fsutil

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// openFolder makes a folder that lets every account of the PC in, the way a
// new folder at the top of a drive does.
func openFolder(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "öffen zoë & co")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	icacls(t, dir, "/grant", "*S-1-5-11:(OI)(CI)M", "/grant", "*S-1-5-32-545:(OI)(CI)RX")
	return dir
}

func icacls(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("icacls", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("icacls %q: %v %s", args, err, out)
	}
	return string(out)
}

func TestFilesMadeInAnOpenFolder(t *testing.T) {
	dir := openFolder(t)
	key, cert, sub := filepath.Join(dir, "key"), filepath.Join(dir, "cert"), filepath.Join(dir, "a", "b")
	if err := WriteFileAtomic(key, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(cert, []byte("c"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := MkdirPrivate(sub); err != nil {
		t.Fatal(err)
	}
	if f, err := OpenAppend(filepath.Join(dir, "log")); err != nil {
		t.Fatal(err)
	} else if _, err := f.WriteString("line"); err != nil || f.Close() != nil {
		t.Fatal(err)
	}
	// What other programs write into a private folder is private too.
	if err := os.WriteFile(filepath.Join(sub, "later"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{key, sub, filepath.Dir(sub), filepath.Join(sub, "later"), filepath.Join(dir, "log")} {
		if everybody, named, err := Exposed(p, false); err != nil || everybody != "" || named != "" {
			t.Errorf("%s: open to %q %q %v", p, everybody, named, err)
		}
	}
	if err := CheckPrivate(key); err != nil {
		t.Error(err)
	}
	// The certificate can be read by all, and changed by nobody else.
	if everybody, named, err := Exposed(cert, true); err != nil || everybody != "" || named != "" {
		t.Errorf("cert: %q %q %v", everybody, named, err)
	}
	if everybody, _, _ := Exposed(cert, false); everybody == "" {
		t.Error("the certificate cannot be read by others")
	}
}

func TestCheckPrivateFindsOpenFiles(t *testing.T) {
	dir := openFolder(t)
	for i, shell := range []func(line string) *exec.Cmd{
		func(line string) *exec.Cmd { return exec.Command("powershell", "-NoProfile", "-Command", line) },
		func(line string) *exec.Cmd {
			c := exec.Command("cmd.exe")
			c.SysProcAttr = &syscall.SysProcAttr{CmdLine: "cmd.exe /d /s /c \"" + line + "\""}
			return c
		},
	} {
		key := filepath.Join(dir, "key "+string(rune('a'+i)))
		if err := os.WriteFile(key, []byte("k"), 0o600); err != nil {
			t.Fatal(err)
		}
		icacls(t, key, "/grant", "*S-1-1-0:R") // on the file itself, not from the folder
		err := CheckPrivate(key)
		if err == nil {
			t.Fatal("a file that everybody can read passed")
		}
		_, fix, ok := strings.Cut(err.Error(), "; run: ")
		if !ok {
			t.Fatal(err)
		}
		if out, err := shell(fix).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", fix, err, out)
		}
		if err := CheckPrivate(key); err != nil {
			t.Errorf("after the fix: %v\n%s", err, icacls(t, key))
		}
		if b, err := os.ReadFile(key); err != nil || string(b) != "k" {
			t.Errorf("after the fix the user reads %q %v", b, err)
		}
	}
	if err := CheckPrivate(filepath.Join(dir, "missing")); !os.IsNotExist(err) {
		t.Errorf("missing file: %v", err)
	}
}

// Somebody let another account in on purpose, or an agent's sandbox did.
func TestNoteNamesAccounts(t *testing.T) {
	key := filepath.Join(t.TempDir(), "key")
	if err := WriteFileAtomic(key, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := Note(key); n != "" {
		t.Errorf("a private file: %s", n)
	}
	icacls(t, key, "/grant", "*S-1-5-19:R") // the local service account
	if err := CheckPrivate(key); err != nil {
		t.Error(err)
	}
	if n := Note(key); !strings.Contains(n, "can also be read") {
		t.Errorf("note %q", n)
	}
}

func TestClose(t *testing.T) {
	dir := openFolder(t)
	inside, public := filepath.Join(dir, "old"), filepath.Join(dir, "ca.pem")
	for _, p := range []string{inside, public} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if everybody, _, err := Exposed(dir, false); err != nil || everybody == "" {
		t.Fatalf("the open folder: %q %v", everybody, err)
	}
	if err := Close(dir, false); err != nil {
		t.Fatal(err)
	}
	if err := Close(public, true); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dir, inside} {
		if everybody, named, err := Exposed(p, false); err != nil || everybody != "" || named != "" {
			t.Errorf("%s: %q %q %v", p, everybody, named, err)
		}
	}
	if everybody, _, _ := Exposed(public, false); everybody == "" {
		t.Error("ca.pem cannot be read by others")
	}
	if everybody, named, err := Exposed(public, true); err != nil || everybody+named != "" {
		t.Errorf("ca.pem can be changed by %q %q %v", everybody, named, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "new"), nil, 0o600); err != nil {
		t.Errorf("the user cannot write any more: %v", err)
	}
}

func TestRightsOfLongPaths(t *testing.T) {
	dir := t.TempDir()
	for range 6 {
		dir = filepath.Join(dir, strings.Repeat("long", 12))
	}
	if err := MkdirPrivate(dir); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "key")
	if err := WriteFileAtomic(p, []byte("k"), 0o600); err != nil {
		t.Fatal(err)
	}
	if everybody, named, err := Exposed(p, false); err != nil || everybody+named != "" {
		t.Errorf("%q %q %v", everybody, named, err)
	}
}

func TestDrives(t *testing.T) {
	dir := t.TempDir()
	if NoRights(dir) || onServer(dir) || BadPlace(dir) != "" {
		t.Errorf("%s: rights kept %v, on a server %v, %q", dir, !NoRights(dir), onServer(dir), BadPlace(dir))
	}
	share := `\\localhost\` + strings.Replace(dir, ":", "$", 1)
	if _, err := os.Stat(share); err != nil {
		t.Skipf("no administrative share here: %v", err)
	}
	if !onServer(share) {
		t.Errorf("%s does not count as a share", share)
	}
	p := filepath.Join(share, "sub", "f")
	if err := MkdirPrivate(filepath.Dir(p)); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckPrivate(p); err != nil {
		t.Error(err)
	}
}
