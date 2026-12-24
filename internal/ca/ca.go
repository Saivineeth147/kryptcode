// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Package ca creates KryptCode's local certificate authority and mints
// short-lived certificates for the hosts an agent talks to, so KryptCode can
// read and rewrite HTTPS requests on the user's own machine.
package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/fsutil"
)

const (
	certFile = "ca.pem"
	keyFile  = "ca-key.pem"
	leafLife = 24 * time.Hour
)

// CA signs leaf certificates.
type CA struct {
	Cert    *x509.Certificate
	CertPEM []byte
	key     crypto.Signer
	leafKey *ecdsa.PrivateKey

	mu    sync.Mutex
	cache map[string]*tls.Certificate
	now   func() time.Time
}

// CertPath is where the CA certificate lives inside dir.
func CertPath(dir string) string { return filepath.Join(dir, certFile) }

// KeyPath is where the CA private key lives inside dir.
func KeyPath(dir string) string { return filepath.Join(dir, keyFile) }

// LoadOrCreate loads the CA from dir, creating it on first use. The key
// file is written with mode 0600 and the directory with 0700; an existing
// key file that others can read is refused, and so is a CA that Unusable
// finds something wrong with.
func LoadOrCreate(dir string) (*CA, bool, error) {
	if missing(KeyPath(dir)) && missing(CertPath(dir)) {
		c, err := create(dir)
		return c, true, err
	}
	if why := Unusable(dir, time.Now()); why != "" {
		return nil, false, fmt.Errorf("%s; make a new one with: kryptcode init", why)
	}
	c, err := Load(dir)
	return c, false, err
}

// Renew makes a new CA in place of the one in dir.
func Renew(dir string) (*CA, error) { return create(dir) }

// Unusable says why the CA in dir has to be made again, or nothing. That is
// when it has expired or one of its two files is gone.
func Unusable(dir string, now time.Time) string {
	switch noKey, noCert := missing(KeyPath(dir)), missing(CertPath(dir)); {
	case noKey && noCert:
		return ""
	case noKey:
		return "the key of the CA is missing (" + KeyPath(dir) + ")"
	case noCert:
		return "the certificate of the CA is missing (" + CertPath(dir) + ")"
	}
	if c, err := Load(dir); err == nil && now.After(c.Cert.NotAfter) {
		return fmt.Sprintf("the CA in %s expired on %s", CertPath(dir), c.Cert.NotAfter.Format("2006-01-02"))
	}
	return ""
}

func missing(path string) bool {
	_, err := os.Stat(path)
	return errors.Is(err, os.ErrNotExist)
}

// ExpiresSoon says when a CA ends that has less than 30 days left, or nothing.
func ExpiresSoon(cert *x509.Certificate, now time.Time) string {
	if now.AddDate(0, 0, 30).Before(cert.NotAfter) {
		return ""
	}
	return "the CA expires on " + cert.NotAfter.Format("2006-01-02") + ". Then: kryptcode init, and restart kryptcode run and the agents"
}

// Load reads an existing CA.
func Load(dir string) (*CA, error) {
	kp := KeyPath(dir)
	if err := fsutil.CheckPrivate(kp); err != nil {
		return nil, err
	}
	certPEM, err := os.ReadFile(CertPath(dir))
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(kp)
	if err != nil {
		return nil, err
	}
	cb, _ := pem.Decode(certPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return nil, fmt.Errorf("CA files in %s are not valid PEM", dir)
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := k.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("CA key is not a signing key")
	}
	return newCA(cert, certPEM, signer)
}

func newCA(cert *x509.Certificate, certPEM []byte, key crypto.Signer) (*CA, error) {
	lk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, CertPEM: certPEM, key: key, leafKey: lk, cache: map[string]*tls.Certificate{}, now: time.Now}, nil
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return n
}

func create(dir string) (*CA, error) {
	if err := fsutil.CanProtect(dir); err != nil {
		return nil, err
	}
	if err := fsutil.MkdirPrivate(dir); err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	id := make([]byte, 4)
	rand.Read(id)
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "KryptCode local CA " + hex.EncodeToString(id), Organization: []string{"KryptCode (this machine only)"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(2, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, _ := x509.ParseCertificate(der)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
	// Write the key first with 0600 via a temp file and rename, so it is
	// never readable by others even briefly.
	if err := fsutil.WriteFileAtomic(KeyPath(dir), keyPEM, 0o600); err != nil {
		return nil, err
	}
	if err := fsutil.WriteFileAtomic(CertPath(dir), certPEM, 0o644); err != nil {
		return nil, err
	}
	return newCA(cert, certPEM, key)
}

// Fingerprint is the SHA-256 of the CA certificate, for display.
func (c *CA) Fingerprint() string {
	s := sha256.Sum256(c.Cert.Raw)
	return hex.EncodeToString(s[:])
}

// Leaf returns a certificate for host (a normalized name or IP), cached
// until shortly before it expires.
func (c *CA) Leaf(host string) (*tls.Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if lc, ok := c.cache[host]; ok && now.Before(lc.Leaf.NotAfter.Add(-time.Hour)) {
		return lc, nil
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(leafLife),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.Cert, &c.leafKey.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	leaf, _ := x509.ParseCertificate(der)
	lc := &tls.Certificate{Certificate: [][]byte{der, c.Cert.Raw}, PrivateKey: c.leafKey, Leaf: leaf}
	if len(c.cache) > 10000 {
		c.cache = map[string]*tls.Certificate{}
	}
	c.cache[host] = lc
	return lc, nil
}

// Pool returns a cert pool holding only this CA, for tests and clients.
func (c *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c.Cert)
	return p
}

// WriteBundle writes the system roots (from the first file found in
// systemBundles) followed by this CA, so tools that take one CA file
// (SSL_CERT_FILE, CODEX_CA_CERTIFICATE, REQUESTS_CA_BUNDLE) keep trusting
// normal sites too.
func (c *CA) WriteBundle(path string) error {
	var out []byte
	for _, f := range systemBundles {
		if b, err := os.ReadFile(f); err == nil && len(b) > 0 {
			out = append(out, b...)
			if out[len(out)-1] != '\n' {
				out = append(out, '\n')
			}
			break
		}
	}
	out = append(out, c.CertPEM...)
	return fsutil.WriteFileAtomic(path, out, 0o644)
}

// NoSystemRoots reports a Linux system without a list of CAs, as in many small
// container images. KryptCode then trusts no server at all.
func NoSystemRoots() bool {
	if runtime.GOOS != "linux" || os.Getenv("SSL_CERT_FILE") != "" || os.Getenv("SSL_CERT_DIR") != "" {
		return false
	}
	for _, f := range systemBundles {
		if st, err := os.Stat(f); err == nil && st.Size() > 0 {
			return false
		}
	}
	return true
}

var systemBundles = []string{
	"/etc/ssl/certs/ca-certificates.crt",         // Debian, Ubuntu, Arch
	"/etc/pki/tls/certs/ca-bundle.crt",           // Fedora, RHEL
	"/etc/ssl/ca-bundle.pem",                     // openSUSE
	"/etc/ssl/cert.pem",                          // macOS, Alpine
	"/usr/local/etc/openssl/cert.pem",            // Homebrew OpenSSL
	"/opt/homebrew/etc/ca-certificates/cert.pem", // Homebrew on Apple silicon
}
