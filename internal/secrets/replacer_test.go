// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"io"
	"math/rand"
	"net/url"
	"strings"
	"testing"
)

type chunkReader struct {
	data  []byte
	sizes []int
}

func (c *chunkReader) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := len(c.data)
	if len(c.sizes) > 0 {
		n = c.sizes[0]
		c.sizes = c.sizes[1:]
		if n < 1 {
			n = 1
		}
	}
	if n > len(c.data) {
		n = len(c.data)
	}
	if n > len(p) {
		n = len(p)
	}
	copy(p, c.data[:n])
	c.data = c.data[n:]
	return n, nil
}

func pairs(kv ...string) []Pair {
	var ps []Pair
	for i := 0; i+1 < len(kv); i += 2 {
		ps = append(ps, Pair{Name: kv[i], From: []byte(kv[i]), To: []byte(kv[i+1])})
	}
	return ps
}

func TestReplaceBasic(t *testing.T) {
	r := NewReplacer(pairs("kcp_a", "SECRET-A", "kcp_ab", "SECRET-AB"))
	got := string(r.Replace([]byte("x kcp_a y kcp_ab z kcp_abc"), nil))
	want := "x SECRET-A y SECRET-AB z SECRET-ABc"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestReaderSplitEveryByte(t *testing.T) {
	r := NewReplacer(pairs("kcp_github", "ghp_realvalue123"))
	in := []byte("Authorization: Bearer kcp_github\nand kcp_githu not this, kcp_github again")
	sizes := make([]int, len(in))
	for i := range sizes {
		sizes[i] = 1
	}
	var hits int
	out, err := io.ReadAll(NewReader(&chunkReader{data: in, sizes: sizes}, r, func(string) { hits++ }))
	if err != nil {
		t.Fatal(err)
	}
	want := r.Replace(in, nil)
	if !bytes.Equal(out, want) {
		t.Fatalf("got %q want %q", out, want)
	}
	if hits != 2 {
		t.Fatalf("hits=%d", hits)
	}
}

// The reader must not hold back bytes that cannot start a match, so that
// streamed events reach the client without waiting for the next chunk.
func TestReaderDoesNotHoldUnrelatedBytes(t *testing.T) {
	r := NewReplacer(pairs("SECRETVALUE", "kcp_x"))
	pr, pw := io.Pipe()
	sr := NewReader(pr, r, nil)
	go func() { pw.Write([]byte("data: hello\n\n")) }()
	buf := make([]byte, 100)
	n, err := sr.Read(buf)
	if err != nil || string(buf[:n]) != "data: hello\n\n" {
		t.Fatalf("got %q err %v", buf[:n], err)
	}
	// "SECR" could start the secret, so it waits; the rest goes out.
	go func() { pw.Write([]byte("data: ok SECR")) }()
	n, _ = sr.Read(buf)
	if string(buf[:n]) != "data: ok " {
		t.Fatalf("got %q", buf[:n])
	}
	go func() { pw.Write([]byte("ETVALUE end")); pw.Close() }()
	rest, _ := io.ReadAll(sr)
	if string(rest) != "kcp_x end" {
		t.Fatalf("got %q", rest)
	}
}

func randomCase(rng *rand.Rand) ([]Pair, []byte) {
	alpha := []byte("abAB_")
	var ps []Pair
	n := 1 + rng.Intn(4)
	for i := 0; i < n; i++ {
		l := 1 + rng.Intn(6)
		from := make([]byte, l)
		for j := range from {
			from[j] = alpha[rng.Intn(len(alpha))]
		}
		ps = append(ps, Pair{Name: string(from), From: from, To: []byte{'<', byte('0' + i), '>'}})
	}
	in := make([]byte, rng.Intn(200))
	for j := range in {
		in[j] = alpha[rng.Intn(len(alpha))]
	}
	return ps, in
}

// Streaming with any chunking must give exactly the one-shot result.
func TestReaderMatchesOneShotRandom(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for iter := 0; iter < 20000; iter++ {
		ps, in := randomCase(rng)
		r := NewReplacer(ps)
		want := r.Replace(in, nil)
		var sizes []int
		for i := 0; i < len(in); i++ {
			sizes = append(sizes, 1+rng.Intn(8))
		}
		got, err := io.ReadAll(NewReader(&chunkReader{data: append([]byte(nil), in...), sizes: sizes}, r, nil))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("iter %d pairs %v in %q: got %q want %q", iter, ps, in, got, want)
		}
	}
}

func FuzzReader(f *testing.F) {
	f.Add([]byte("kcp_a kcp_ab"), []byte("kcp_a"), []byte("kcp_ab"), uint8(3))
	f.Fuzz(func(t *testing.T, in, a, b []byte, chunk uint8) {
		r := NewReplacer([]Pair{{Name: "a", From: a, To: []byte("<A>")}, {Name: "b", From: b, To: []byte("<B>")}})
		want := r.Replace(in, nil)
		size := int(chunk%16) + 1
		var sizes []int
		for i := 0; i < len(in); i++ {
			sizes = append(sizes, size)
		}
		got, err := io.ReadAll(NewReader(&chunkReader{data: append([]byte(nil), in...), sizes: sizes}, r, nil))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("got %q want %q", got, want)
		}
	})
}

// An echoed secret in base64 (any alphabet, offset or padding) or hex is
// scrubbed like the plain value.
func TestEncodedSecretsAreScrubbed(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	encs := map[string]func([]byte) string{
		"std":     base64.StdEncoding.EncodeToString,
		"raw std": base64.RawStdEncoding.EncodeToString,
		"url":     base64.URLEncoding.EncodeToString,
		"raw url": base64.RawURLEncoding.EncodeToString,
		"hex":     hex.EncodeToString,
		"HEX":     func(b []byte) string { return strings.ToUpper(hex.EncodeToString(b)) },
	}
	for i := 0; i < 2000; i++ {
		secret := make([]byte, 8+rng.Intn(60))
		rng.Read(secret)
		prefix := make([]byte, rng.Intn(9)) // every offset modulo 3
		rng.Read(prefix)
		suffix := make([]byte, rng.Intn(5))
		rng.Read(suffix)
		var pairs []Pair
		for _, v := range Variants(secret) {
			pairs = append(pairs, Pair{Name: "s", From: v, To: []byte("kcp_s")})
		}
		r := NewReplacer(pairs)
		for name, enc := range encs {
			text := enc(append(append(append([]byte{}, prefix...), secret...), suffix...))
			if n := len(r.Contains([]byte(text))); n == 0 {
				t.Fatalf("%s: secret %x with prefix %d bytes not found in %s", name, secret, len(prefix), text)
			}
		}
	}
}

// Encoded forms must not match unrelated content.
func TestEncodedFormsNoFalsePositives(t *testing.T) {
	var pairs []Pair
	for _, s := range []string{"ghp_REALSECRET_1234567890abcdef", "short123", "sk-ant-api03-abcdefghijklmnop"} {
		for _, v := range Variants([]byte(s)) {
			pairs = append(pairs, Pair{Name: s, From: v, To: []byte("kcp_x")})
		}
	}
	r := NewReplacer(pairs)
	rng := rand.New(rand.NewSource(1))
	blob := make([]byte, 4<<20)
	rng.Read(blob)
	for _, text := range []string{base64.StdEncoding.EncodeToString(blob), hex.EncodeToString(blob[:1<<20]), strings.Repeat("The quick brown fox, 0123456789 ABCDEF abcdef. ", 20000)} {
		if hits := r.Contains([]byte(text)); len(hits) != 0 {
			t.Fatalf("false positive: %v", hits)
		}
	}
	for _, v := range Variants([]byte("short123")) {
		if len(v) < 8 {
			t.Errorf("variant %q is too short to be safe", v)
		}
	}
}

// Escaped forms that JSON and URL writers other than Go's produce.
func TestEscapedSecretFormsAreScrubbed(t *testing.T) {
	secret := []byte(`s3cr3t/with+chars&=?<x>"q\`)
	var pairs []Pair
	for _, v := range Variants(secret) {
		pairs = append(pairs, Pair{Name: "s", From: v, To: []byte("kcp_s")})
	}
	r := NewReplacer(pairs)
	for name, text := range map[string]string{
		"json \\/":                `{"k":"s3cr3t\/with+chars\u0026=?\u003cx\u003e\"q\\"}`,
		"json no html, \\/":       `{"k":"s3cr3t\/with+chars&=?<x>\"q\\"}`,
		"json no html":            `{"k":"s3cr3t/with+chars&=?<x>\"q\\"}`,
		"query lower %xx":         "k=s3cr3t%2fwith%2bchars%26%3d%3f%3cx%3e%22q%5c",
		"path lower %xx":          strings.ToLower(url.PathEscape(string(secret))),
		"json all \\u00xx":        `"s3cr3t\u002fwith\u002bchars\u0026\u003d\u003f\u003cx\u003e\u0022q\u005c"`,
		"json all \\u00XX":        `"s3cr3t\u002Fwith\u002Bchars\u0026\u003D\u003F\u003Cx\u003E\u0022q\u005C"`,
		"plain still":             string(secret),
		"html entities":           "<p>s3cr3t/with+chars&amp;=?&lt;x&gt;&#34;q\\</p>",
		"html entities, python":   "s3cr3t/with+chars&amp;=?&lt;x&gt;&quot;q\\",
		"every byte %XX":          "%73%33%63%72%33%74%2F%77%69%74%68%2B%63%68%61%72%73%26%3D%3F%3C%78%3E%22%71%5C",
		"every byte %xx":          "%73%33%63%72%33%74%2f%77%69%74%68%2b%63%68%61%72%73%26%3d%3f%3c%78%3e%22%71%5c",
		"python quote()":          "s3cr3t/with%2Bchars%26%3D%3F%3Cx%3E%22q%5C",
		"js encodeURI":            "s3cr3t/with+chars&=?%3Cx%3E%22q%5C",
		"js encodeURIComponent":   "s3cr3t%2Fwith%2Bchars%26%3D%3F%3Cx%3E%22q%5C",
		"query upper still works": url.QueryEscape(string(secret)),
	} {
		if len(r.Contains([]byte(text))) == 0 {
			t.Errorf("%s: not found in %s", name, text)
		}
	}
	if got := lowerPercent("a%2Fb%ZZ%3"); got != "a%2fb%ZZ%3" {
		t.Errorf("lowerPercent: %q", got)
	}
	if uEscapePunct("abcdefgh", false) != "" {
		t.Error("uEscapePunct of a word without punctuation should be empty")
	}
}

type cutReader struct {
	data []byte
	err  error
}

func (c *cutReader) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, c.err
	}
	n := copy(p, c.data)
	c.data = c.data[n:]
	return n, nil
}

// What comes back at the end of a stream must not depend on whether it is
// the start of a secret: otherwise an agent could have a server echo its
// guesses and learn a secret one character at a time.
func TestReaderEndGivesNoGuessingOracle(t *testing.T) {
	secret := []byte("sk-0123456789abcdefghij")
	other := []byte("sk-0123zzzzzzzzzzzzzzzz")
	r := NewReplacer([]Pair{{Name: "k", From: secret, To: []byte("kcp_k")}, {Name: "o", From: other, To: []byte("kcp_o")}})
	read := func(data []byte, err error) string {
		b, _ := io.ReadAll(NewReader(&cutReader{data: data, err: err}, r, nil))
		return string(b)
	}
	for _, end := range []error{io.EOF, io.ErrUnexpectedEOF} {
		for n := 1; n < len(secret); n++ {
			right := "echo=" + string(secret[:n])
			wrong := "echo=" + string(secret[:n-1]) + "!"
			if got := read([]byte(right), end); got != right {
				t.Fatalf("%v: a correct guess of %d chars came back as %q", end, n, got)
			}
			if got := read([]byte(wrong), end); got != wrong {
				t.Fatalf("%v: a wrong guess came back as %q", end, got)
			}
		}
		// A whole secret is still replaced.
		if got := read(append([]byte("echo="), secret...), end); got != "echo=kcp_k" {
			t.Fatalf("%v: whole secret: %q", end, got)
		}
	}
}
