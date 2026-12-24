// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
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

// feed hands the reader its input piece by piece, and says what has come out
// after each one. A nil piece ends the data in good order, or with err.
type feed struct {
	t   *testing.T
	sr  *Reader
	in  chan []byte
	got chan []byte
	err error
}

func (f *feed) Read(p []byte) (int, error) {
	f.got <- nil // all that came before is out now
	b := <-f.in
	if b == nil {
		return 0, f.err
	}
	return copy(p, b), nil
}

func newFeed(t *testing.T, r *Replacer, end error) *feed {
	f := &feed{t: t, in: make(chan []byte), got: make(chan []byte), err: end}
	f.sr = NewReader(f, r, nil)
	go func() {
		p := make([]byte, 7)
		for {
			n, err := f.sr.Read(p)
			f.got <- append([]byte{}, p[:n]...)
			if err != nil {
				close(f.got)
				return
			}
		}
	}()
	<-f.got
	return f
}

func (f *feed) send(piece string) string {
	f.in <- []byte(piece)
	return f.wait()
}

func (f *feed) end() string {
	f.in <- nil
	return f.wait()
}

func (f *feed) wait() string {
	var out []byte
	for b := range f.got {
		if b == nil {
			break
		}
		out = append(out, b...)
	}
	return string(out)
}

const testPEM = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIJ1hsZ3v\n-----END PRIVATE KEY-----\n"

// secretKinds are secrets of every kind that matters for what can be held.
var secretKinds = map[string]string{
	"token":       "ghp_REALSECRET_1234567890abcdef",
	"punctuation": `sk-t/a+K=b"c'&<d>/x9+=`,
	"passphrase":  "correct horse battery staple",
	"private key": testPEM,
	"not ASCII":   "pässwörter-1234",
}

func allForms(name, secret string) *Replacer {
	var ps []Pair
	for _, v := range Variants([]byte(secret)) {
		ps = append(ps, Pair{Name: name, From: v, To: []byte("kcp_x")})
	}
	return NewReplacer(ps)
}

// Events, lines and words go out at once, without waiting for what the server
// sends next, if ever.
func TestReaderDoesNotWait(t *testing.T) {
	for kind, secret := range secretKinds {
		f := newFeed(t, allForms(kind, secret), io.EOF)
		for _, piece := range []string{"event: message\ndata: {\"a\":\"b c\"}\n\n", ": ping\r\n\r\n", "data: " + "x\n\n"} {
			if got := f.send(piece); got != piece {
				t.Errorf("%s: %q came out as %q", kind, piece, got)
			}
		}
		f.end()
	}
	f := newFeed(t, allForms("token", secretKinds["token"]), io.EOF)
	for _, piece := range []string{"{\"a\":1}\n", "Password: ", "a\tb\t", "\x00\x00\x01\x02frame\x00", "é"} {
		if got := f.send(piece); got != piece {
			t.Errorf("%q came out as %q", piece, got)
		}
	}
	if got := f.send("word"); got != "" {
		t.Errorf("a word that may go on came out as %q", got)
	}
	if got := f.end(); got != "word" {
		t.Errorf("at the end: %q", got)
	}
}

// A server that pauses or stops in the middle of a secret, in any form and
// at any byte, shows nothing of it.
func TestPauseInSecretShowsNothing(t *testing.T) {
	for kind, secret := range secretKinds {
		r := allForms(kind, secret)
		for _, form := range Variants([]byte(secret)) {
			for n := 1; n < len(form); n++ {
				f := newFeed(t, r, io.EOF)
				if got := f.send("id=\n\n" + string(form[:n])); got != "id=\n\n" {
					t.Fatalf("%s: %q, pause after %d bytes: %q", kind, form, n, got)
				}
				if got := f.send(string(form[n:])) + f.send(" end") + f.end(); got != "kcp_x end" {
					t.Fatalf("%s: %q, after the pause at %d: %q", kind, form, n, got)
				}
				f = newFeed(t, r, io.ErrUnexpectedEOF)
				if got := f.send("id=\n\n"+string(form[:n])) + f.end(); got != "id=\n\n" {
					t.Fatalf("%s: %q, cut off after %d bytes: %q", kind, form, n, got)
				}
			}
		}
	}
}

func randomCase(rng *rand.Rand) ([]Pair, []byte) {
	alpha := []byte("abAB_ \n")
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
		// and at no time more is out than was final then
		var out []byte
		for st, i := NewStream(r, nil), 0; i < len(in); i += size {
			end := min(i+size, len(in))
			out = append(out, st.Push(in[i:end])...)
			for _, next := range [][]byte{in[end:], a, b, append([]byte(" "), a...)} {
				if all := r.Replace(append(append([]byte(nil), in[:end]...), next...), nil); !bytes.HasPrefix(all, out) {
					t.Fatalf("%q was out after %q, but %q makes it %q", out, in[:end], next, all)
				}
			}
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
	for n := 1; n < len(secret); n++ {
		right := "echo= " + string(secret[:n])
		wrong := "echo= " + string(secret[:n-1]) + "!"
		if got := read([]byte(right), io.EOF); got != right {
			t.Fatalf("a correct guess of %d chars came back as %q", n, got)
		}
		if got := read([]byte(wrong), io.EOF); got != wrong {
			t.Fatalf("a wrong guess came back as %q", got)
		}
		// Cut off: the last word is gone, whatever it is.
		if a, b := read([]byte(right), io.ErrUnexpectedEOF), read([]byte(wrong), io.ErrUnexpectedEOF); a != "echo= " || b != a {
			t.Fatalf("cut off after a guess of %d chars: right %q, wrong %q", n, a, b)
		}
	}
	// A whole secret is still replaced.
	if got := read(append([]byte("echo="), secret...), io.EOF); got != "echo=kcp_k" {
		t.Fatalf("whole secret: %q", got)
	}
}

// endReader gives its data and then err, in the same call if together.
type endReader struct {
	data     []byte
	err      error
	together bool
}

func (e *endReader) Read(p []byte) (int, error) {
	if len(e.data) == 0 {
		return 0, e.err
	}
	n := copy(p, e.data)
	e.data = e.data[n:]
	if len(e.data) == 0 && e.together {
		return n, e.err
	}
	return n, nil
}

// pieces returns the sizes of the reads an agent's proxy would flush.
func pieces(sr *Reader) []int {
	var sizes []int
	p := make([]byte, 64<<10)
	for {
		n, err := sr.Read(p)
		if n > 0 {
			sizes = append(sizes, n)
		}
		if err != nil {
			return sizes
		}
	}
}

// The pieces a response goes out in must not depend on whether an echoed
// guess starts a secret either, or the sizes of the HTTP chunks or
// WebSocket frames would give the same answer the bytes no longer give.
func TestReaderPiecesGiveNoGuessingOracle(t *testing.T) {
	secret := []byte("sk-0123456789abcdefghij")
	r := NewReplacer([]Pair{{Name: "k", From: secret, To: []byte("kcp_k")}})
	for n := 1; n < len(secret); n++ {
		right := "echo=" + string(secret[:n])
		wrong := "echo=" + string(secret[:n-1]) + "!"
		for _, together := range []bool{false, true} {
			for _, tail := range []string{"", " and more"} {
				a := pieces(NewReader(&endReader{data: []byte(right + tail), err: io.EOF, together: together}, r, nil))
				b := pieces(NewReader(&endReader{data: []byte(wrong + tail), err: io.EOF, together: together}, r, nil))
				if fmt.Sprint(a) != fmt.Sprint(b) {
					t.Fatalf("guess of %d chars (together=%v, tail %q): right %v, wrong %v", n, together, tail, a, b)
				}
			}
		}
	}
}

// fixedReader returns pieces of one size, like TLS records from a server.
type fixedReader struct {
	b    []byte
	size int
}

func (c *fixedReader) Read(p []byte) (int, error) {
	if len(c.b) == 0 {
		return 0, io.EOF
	}
	n := min(c.size, len(c.b), len(p))
	copy(p, c.b[:n])
	c.b = c.b[n:]
	return n, nil
}

// The reviewer's case: a guess placed right at a read boundary, at any read
// size and around 256 KB, with every encoded form of a real-looking token.
// Piece sizes must not depend on whether the guess starts the token.
func TestReaderPiecesAtReadBoundaries(t *testing.T) {
	secret := "ghp_REALSECRET_1234567890abcdef"
	var ps []Pair
	for _, v := range Variants([]byte(secret)) {
		ps = append(ps, Pair{Name: "gh", From: v, To: []byte("kcp_github")})
	}
	r := NewReplacer(ps)
	right, wrong := "ghp_REALSEC", "ghp_REALSEX"
	for _, size := range []int{1, 2, 3, 7, 16, 100, 1000, 4096, 16 << 10, 32 << 10, 64 << 10} {
		for _, pad := range []int{0, 1, size - len(right), 256<<10 - len(right), 256<<10 + 13} {
			if pad < 0 || size < 64 && pad > 4096 {
				continue
			}
			for _, fill := range []string{".", " ", ". "} { // without and with breaks
				shape := func(guess string) string {
					body := append(bytes.Repeat([]byte(fill), pad), guess...)
					body = append(body, bytes.Repeat([]byte(fill), 3*size)...)
					return fmt.Sprint(pieces(NewReader(&fixedReader{b: body, size: size}, r, nil)))
				}
				if a, b := shape(right), shape(wrong); a != b {
					t.Fatalf("read size %d, pad %d, fill %q: right %.200s, wrong %.200s", size, pad, fill, a, b)
				}
			}
		}
	}
}

// When the server pauses right after the guess, the same goes out during the
// pause and after it, whether the guess is right or wrong.
func TestReaderPauseAfterGuess(t *testing.T) {
	secret := "sk-0123456789abcdefghij"
	r := NewReplacer([]Pair{{Name: "k", From: []byte(secret), To: []byte("kcp_k")}})
	shape := func(guess, next string) []int {
		f := newFeed(t, r, io.EOF)
		return []int{len(f.send("echo= " + guess)), len(f.send(next)), len(f.end())}
	}
	for n := 1; n < len(secret); n++ {
		for _, next := range []string{" tail", "tail", "\n\n"} {
			a, b := shape(secret[:n], next), shape(secret[:n-1]+"!", next)
			if fmt.Sprint(a) != fmt.Sprint(b) {
				t.Fatalf("guess of %d chars, then %q: right %v, wrong %v", n, next, a, b)
			}
		}
	}
}
