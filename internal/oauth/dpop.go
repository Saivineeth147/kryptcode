// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Package oauth is KryptCode's OAuth broker: it keeps refresh tokens away
// from agents and attaches short-lived access tokens (DPoP-bound where the
// provider supports it) to agent requests on the way out.
package oauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

var b64 = base64.RawURLEncoding

// Key is a DPoP key pair (ES256, P-256).
type Key struct {
	priv       *ecdsa.PrivateKey
	JWK        map[string]string
	Thumbprint string // RFC 7638, base64url SHA-256

	mu     sync.Mutex
	nonces map[string]string // origin -> latest DPoP-Nonce
}

// NewKey makes a fresh key.
func NewKey() (*Key, error) {
	p, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return keyFrom(p)
}

func keyFrom(p *ecdsa.PrivateKey) (*Key, error) {
	// Uncompressed point: 0x04, then X and Y, 32 bytes each for P-256.
	pt, err := p.PublicKey.Bytes()
	if err != nil || len(pt) != 65 {
		return nil, errors.New("DPoP key must be an EC P-256 key")
	}
	jwk := map[string]string{"kty": "EC", "crv": "P-256", "x": b64.EncodeToString(pt[1:33]), "y": b64.EncodeToString(pt[33:])}
	return &Key{priv: p, JWK: jwk, Thumbprint: Thumbprint(jwk), nonces: map[string]string{}}, nil
}

// Thumbprint computes the RFC 7638 thumbprint of an EC JWK.
func Thumbprint(jwk map[string]string) string {
	canon := fmt.Sprintf(`{"crv":%q,"kty":%q,"x":%q,"y":%q}`, jwk["crv"], jwk["kty"], jwk["x"], jwk["y"])
	s := sha256.Sum256([]byte(canon))
	return b64.EncodeToString(s[:])
}

// PEM encodes the private key for storage.
func (k *Key) PEM() (string, error) {
	b, err := x509.MarshalPKCS8PrivateKey(k.priv)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b})), nil
}

// KeyFromPEM loads a stored key.
func KeyFromPEM(s string) (*Key, error) {
	blk, _ := pem.Decode([]byte(s))
	if blk == nil {
		return nil, errors.New("DPoP key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	p, ok := k.(*ecdsa.PrivateKey)
	if !ok || p.Curve != elliptic.P256() {
		return nil, errors.New("DPoP key must be an EC P-256 key")
	}
	return keyFrom(p)
}

// HTU is the htu claim for a URL: scheme, host and path, no query or
// fragment, scheme and host in lower case, default port dropped.
func HTU(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if p := u.Port(); p != "" && (scheme != "https" || p != "443") && (scheme != "http" || p != "80") {
		host += ":" + p
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path, nil
}

func origin(htu string) string {
	u, err := url.Parse(htu)
	if err != nil {
		return htu
	}
	return u.Scheme + "://" + u.Host
}

// Nonce returns the latest nonce the server at this URL's origin gave.
func (k *Key) Nonce(rawURL string) string {
	h, err := HTU(rawURL)
	if err != nil {
		return ""
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.nonces[origin(h)]
}

// SetNonce records a DPoP-Nonce from a server response.
func (k *Key) SetNonce(rawURL, nonce string) {
	if nonce == "" {
		return
	}
	h, err := HTU(rawURL)
	if err != nil {
		return
	}
	k.mu.Lock()
	k.nonces[origin(h)] = nonce
	k.mu.Unlock()
}

// ATH is the ath claim: base64url SHA-256 of the access token.
func ATH(accessToken string) string {
	s := sha256.Sum256([]byte(accessToken))
	return b64.EncodeToString(s[:])
}

// Proof builds a DPoP proof JWT. accessToken may be empty (token
// endpoint); nonce may be empty.
func (k *Key) Proof(method, rawURL, accessToken, nonce string, now time.Time) (string, error) {
	htu, err := HTU(rawURL)
	if err != nil {
		return "", err
	}
	jti := make([]byte, 16)
	rand.Read(jti)
	hdr := map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": k.JWK}
	claims := map[string]any{"jti": hex.EncodeToString(jti), "htm": strings.ToUpper(method), "htu": htu, "iat": now.Unix()}
	if accessToken != "" {
		claims["ath"] = ATH(accessToken)
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	hb, _ := json.Marshal(hdr)
	cb, _ := json.Marshal(claims)
	signing := b64.EncodeToString(hb) + "." + b64.EncodeToString(cb)
	sum := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, k.priv, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signing + "." + b64.EncodeToString(sig), nil
}
