// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/x509"
	"os"
	"runtime"
	"testing"
)

func TestCreateLoadAndPermissions(t *testing.T) {
	dir := t.TempDir()
	c, created, err := LoadOrCreate(dir)
	if err != nil || !created {
		t.Fatalf("create: %v %v", created, err)
	}
	st, _ := os.Stat(KeyPath(dir))
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", st.Mode().Perm())
	}
	c2, created, err := LoadOrCreate(dir)
	if err != nil || created {
		t.Fatalf("load: %v %v", created, err)
	}
	if c.Fingerprint() != c2.Fingerprint() {
		t.Fatal("fingerprint changed")
	}
	if runtime.GOOS == "windows" {
		return // mode bits do not describe access on Windows
	}
	os.Chmod(KeyPath(dir), 0o644)
	if _, err := Load(dir); err == nil {
		t.Fatal("expected refusal of world-readable key")
	}
}

func TestLeafVerifiesForNameAndIP(t *testing.T) {
	c, _, err := LoadOrCreate(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"api.example.com", "::1", "127.0.0.1"} {
		lc, err := c.Leaf(h)
		if err != nil {
			t.Fatal(err)
		}
		_, err = lc.Leaf.Verify(x509.VerifyOptions{DNSName: h, Roots: c.Pool()})
		if err != nil {
			t.Fatalf("%s: %v", h, err)
		}
		if _, err := lc.Leaf.Verify(x509.VerifyOptions{DNSName: "other.example.com", Roots: c.Pool()}); err == nil {
			t.Fatalf("%s: leaf verified for the wrong name", h)
		}
	}
	a, _ := c.Leaf("x.example")
	b, _ := c.Leaf("x.example")
	if a != b {
		t.Fatal("leaf not cached")
	}
}
