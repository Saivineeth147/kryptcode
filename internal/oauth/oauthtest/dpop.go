// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package oauthtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"

	"github.com/Saivineeth147/kryptcode/internal/oauth"
)

var b64 = base64.RawURLEncoding

// ProofClaims is what VerifyProof returns.
type ProofClaims struct {
	JTI, HTM, HTU, ATH, Nonce string
	IAT                       int64
	Thumbprint                string
}

// VerifyProof checks a DPoP proof's form and signature. Freshness, replay
// and nonce checks are left to the caller.
func VerifyProof(proof string) (*ProofClaims, error) {
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return nil, errors.New("proof is not a JWT")
	}
	hb, err := b64.DecodeString(parts[0])
	if err != nil {
		return nil, err
	}
	var hdr struct {
		Typ string            `json:"typ"`
		Alg string            `json:"alg"`
		JWK map[string]string `json:"jwk"`
	}
	if err := json.Unmarshal(hb, &hdr); err != nil {
		return nil, err
	}
	if hdr.Typ != "dpop+jwt" || hdr.Alg != "ES256" || hdr.JWK["kty"] != "EC" || hdr.JWK["crv"] != "P-256" || hdr.JWK["d"] != "" {
		return nil, errors.New("bad DPoP header")
	}
	xb, err1 := b64.DecodeString(hdr.JWK["x"])
	yb, err2 := b64.DecodeString(hdr.JWK["y"])
	if err1 != nil || err2 != nil {
		return nil, errors.New("bad jwk")
	}
	if len(xb) != 32 || len(yb) != 32 {
		return nil, errors.New("bad jwk")
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, xb...), yb...))
	if err != nil {
		return nil, errors.New("bad jwk point")
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return nil, errors.New("bad signature encoding")
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		return nil, errors.New("bad DPoP signature")
	}
	cb, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var c struct {
		JTI   string `json:"jti"`
		HTM   string `json:"htm"`
		HTU   string `json:"htu"`
		IAT   int64  `json:"iat"`
		ATH   string `json:"ath"`
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal(cb, &c); err != nil {
		return nil, err
	}
	if c.JTI == "" || c.HTM == "" || c.HTU == "" || c.IAT == 0 {
		return nil, errors.New("missing DPoP claims")
	}
	return &ProofClaims{JTI: c.JTI, HTM: c.HTM, HTU: c.HTU, IAT: c.IAT, ATH: c.ATH, Nonce: c.Nonce, Thumbprint: oauth.Thumbprint(hdr.JWK)}, nil
}
