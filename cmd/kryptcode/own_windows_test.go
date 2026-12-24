// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Saivineeth147/kryptcode/internal/ca"
	"github.com/Saivineeth147/kryptcode/internal/fsutil"
)

// openToAll gives every account of the PC the rights that a new folder at the
// top of a drive gives them.
func openToAll(t *testing.T, dir string) {
	t.Helper()
	if out, err := exec.Command("icacls", dir, "/grant", "*S-1-5-11:(OI)(CI)M").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
}

func openFiles(t *testing.T, dir string) (open []string) {
	t.Helper()
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		public := strings.HasSuffix(p, "ca.pem") || strings.HasSuffix(p, "ca-bundle.pem") || strings.Contains(p, "curl")
		if everybody, named, err := fsutil.Exposed(p, public); err != nil || everybody+named != "" {
			open = append(open, d.Name())
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return open
}

// A folder as an older version left it outside the user's own folder: every
// file open. init and run close it and keep what is in it.
func TestOldOpenFolderIsClosed(t *testing.T) {
	for _, how := range []string{"init", "run"} {
		dir := filepath.Join(t.TempDir(), "kryptcode")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		openToAll(t, dir)
		path := filepath.Join(dir, "kryptcode.yaml")
		old := map[string]string{"kryptcode.yaml": "home: .\n", "audit.jsonl": "", "ca-bundle.pem": "", "agents/a.token": "token-of-a", "grants/g.json": "{}", "curl/.curlrc": ""}
		for name, text := range old {
			p := filepath.Join(dir, name)
			_ = os.Mkdir(filepath.Dir(p), 0o700)
			if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		made := filepath.Join(t.TempDir(), "made")
		if _, _, err := ca.LoadOrCreate(made); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"ca.pem", "ca-key.pem"} {
			b, err := os.ReadFile(filepath.Join(made, name))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		before, err := ca.Load(made)
		if err != nil {
			t.Fatal(err)
		}
		if n := len(openFiles(t, dir)); n < 10 {
			t.Fatalf("only %d files are open", n)
		}
		if how == "init" {
			if code := runMain("init", []string{"--config", path}); code != 0 {
				t.Fatalf("init exit %d", code)
			}
		} else if err := closeAll(dir, "kryptcode.yaml"); err != nil {
			t.Fatal(err)
		}
		if open := openFiles(t, dir); len(open) > 0 {
			t.Errorf("%s: still open: %q", how, open)
		}
		if b, _ := os.ReadFile(filepath.Join(dir, "agents", "a.token")); string(b) != "token-of-a" {
			t.Errorf("%s: token is %q", how, b)
		}
		if after, err := ca.Load(dir); err != nil || after.Fingerprint() != before.Fingerprint() {
			t.Errorf("%s: the CA changed: %v", how, err)
		}
	}
}

// A project folder keeps its rights, KryptCode's files in it do not.
func TestSharedFolderKeepsItsRights(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "project")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	openToAll(t, dir)
	for _, name := range []string{"kryptcode.yaml", "main.go"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := closeAll(dir, "kryptcode.yaml"); err != nil {
		t.Fatal(err)
	}
	if open := strings.Join(openFiles(t, dir), " "); open != "project main.go" {
		t.Errorf("open: %s", open)
	}
}

func TestOwnFilesInTheUserFolder(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "kc")
	if code := runMain("init", []string{"--config", filepath.Join(dir, "kryptcode.yaml")}); code != 0 {
		t.Fatalf("init exit %d", code)
	}
	if open := openFiles(t, dir); len(open) > 0 {
		t.Errorf("open: %q", open)
	}
}
