// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"bytes"
	"io"
	"math/rand"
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
	r := NewReplacer(pairs("tgp_a", "SECRET-A", "tgp_ab", "SECRET-AB"))
	got := string(r.Replace([]byte("x tgp_a y tgp_ab z tgp_abc"), nil))
	want := "x SECRET-A y SECRET-AB z SECRET-ABc"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestReaderSplitEveryByte(t *testing.T) {
	r := NewReplacer(pairs("tgp_github", "ghp_realvalue123"))
	in := []byte("Authorization: Bearer tgp_github\nand tgp_githu not this, tgp_github again")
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
	r := NewReplacer(pairs("SECRETVALUE", "tgp_x"))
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
	if string(rest) != "tgp_x end" {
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
	f.Add([]byte("tgp_a tgp_ab"), []byte("tgp_a"), []byte("tgp_ab"), uint8(3))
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
