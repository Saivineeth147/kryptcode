// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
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

// A CA that has expired, or lost one of its files, is refused with a reason
// until Renew makes another.
func TestUnusableAndRenew(t *testing.T) {
	for name, breakIt := range map[string]func(dir string) error{
		"expired":                      expire,
		"key of the CA is missing":     func(dir string) error { return os.Remove(KeyPath(dir)) },
		"certificate of the CA is mis": func(dir string) error { return os.Remove(CertPath(dir)) },
	} {
		dir := t.TempDir()
		old, _, err := LoadOrCreate(dir)
		if err != nil {
			t.Fatal(err)
		}
		if why := Unusable(dir, time.Now()); why != "" {
			t.Fatalf("a good CA: %s", why)
		}
		if err := breakIt(dir); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadOrCreate(dir); err == nil || !strings.Contains(err.Error(), name) || !strings.Contains(err.Error(), "kryptcode init") {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := Renew(dir); err != nil {
			t.Fatal(err)
		}
		c, created, err := LoadOrCreate(dir)
		if err != nil || created || c.Fingerprint() == old.Fingerprint() {
			t.Errorf("%s: after Renew: %v %v", name, created, err)
		}
	}
	if why := Unusable(t.TempDir(), time.Now()); why != "" {
		t.Errorf("no CA at all: %s", why)
	}
}

// expire gives the CA in dir a certificate that ended yesterday.
func expire(dir string) error {
	c, err := Load(dir)
	if err != nil {
		return err
	}
	past := *c.Cert
	past.NotBefore, past.NotAfter = time.Now().AddDate(-2, 0, 0), time.Now().AddDate(0, 0, -1)
	der, err := x509.CreateCertificate(rand.Reader, &past, &past, c.key.Public(), c.key)
	if err != nil {
		return err
	}
	return os.WriteFile(CertPath(dir), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
}

func TestExpiresSoon(t *testing.T) {
	end := time.Date(2028, 5, 1, 0, 0, 0, 0, time.UTC)
	c := &x509.Certificate{NotAfter: end}
	if s := ExpiresSoon(c, end.AddDate(0, 0, -31)); s != "" {
		t.Error(s)
	}
	if s := ExpiresSoon(c, end.AddDate(0, 0, -29)); !strings.Contains(s, "2028-05-01") {
		t.Errorf("%q", s)
	}
}
