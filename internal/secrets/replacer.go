// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Package secrets holds the placeholder and secret store and the byte
// replacer that swaps placeholders for secrets on the way out and secrets
// for placeholders on the way back.
package secrets

import (
	"bytes"
	"io"
)

// Pair is one replacement: every From becomes To. Name says which secret
// the pair belongs to, for the audit log.
type Pair struct {
	Name string
	From []byte
	To   []byte
}

// Replacer replaces several byte strings at once. At each position it takes
// the leftmost match and, when two start at the same byte, the longest one.
// Replaced output is never scanned again.
type Replacer struct {
	pairs   []Pair
	maxFrom int
}

// NewReplacer builds a replacer. Pairs with an empty From are dropped.
func NewReplacer(pairs []Pair) *Replacer {
	r := &Replacer{}
	for _, p := range pairs {
		if len(p.From) == 0 {
			continue
		}
		r.pairs = append(r.pairs, p)
		if len(p.From) > r.maxFrom {
			r.maxFrom = len(p.From)
		}
	}
	return r
}

// Empty reports whether the replacer has nothing to replace.
func (r *Replacer) Empty() bool { return r == nil || len(r.pairs) == 0 }

// next finds the leftmost, longest match in b. It returns -1 when none.
func (r *Replacer) next(b []byte) (int, *Pair) {
	best, bi := -1, -1
	for i := range r.pairs {
		idx := bytes.Index(b, r.pairs[i].From)
		if idx < 0 {
			continue
		}
		if best < 0 || idx < best || (idx == best && len(r.pairs[i].From) > len(r.pairs[bi].From)) {
			best, bi = idx, i
		}
	}
	if best < 0 {
		return -1, nil
	}
	return best, &r.pairs[bi]
}

// Replace returns b with every match replaced, and calls hit (if not nil)
// once per replacement with the pair's name.
func (r *Replacer) Replace(b []byte, hit func(name string)) []byte {
	if r.Empty() {
		return b
	}
	var out []byte
	rest := b
	changed := false
	for {
		idx, p := r.next(rest)
		if p == nil {
			break
		}
		if !changed {
			out = make([]byte, 0, len(b))
			changed = true
		}
		out = append(out, rest[:idx]...)
		out = append(out, p.To...)
		if hit != nil {
			hit(p.Name)
		}
		rest = rest[idx+len(p.From):]
	}
	if !changed {
		return b
	}
	return append(out, rest...)
}

// ReplaceString is Replace for strings.
func (r *Replacer) ReplaceString(s string, hit func(name string)) string {
	if r.Empty() {
		return s
	}
	return string(r.Replace([]byte(s), hit))
}

// Contains reports which pair names occur in b, without changing it.
func (r *Replacer) Contains(b []byte) []string {
	var names []string
	r.Replace(b, func(n string) { names = append(names, n) })
	return names
}

// heldTail returns how many bytes at the end of b could be the start of a
// match. Only those bytes need to wait for more input; the rest can go out.
func (r *Replacer) heldTail(b []byte) int {
	longest := min(r.maxFrom-1, len(b))
	for k := longest; k > 0; k-- {
		suffix := b[len(b)-k:]
		for i := range r.pairs {
			if bytes.HasPrefix(r.pairs[i].From, suffix) {
				return k
			}
		}
	}
	return 0
}

// Reader wraps src and replaces matches as bytes stream through, including
// matches split across reads. It holds back only the few bytes that could
// begin a match, so streamed responses such as server-sent events still
// arrive promptly.
//
// Output goes out in batches, and a batch is let go only once nothing is
// held back. Otherwise the bytes before a held tail would go out at once
// and the tail later, and since the proxy flushes every read, the size of
// the pieces an agent receives would tell it how many of an echoed guess's
// last bytes start a secret.
type Reader struct {
	src      Stream
	in       io.Reader
	out      []byte // output ready to hand out
	buf      []byte
	err      error // sticky error from src
	whole    bool  // collect up to maxBatch before handing anything out
	draining bool  // a batch is being handed out
}

// maxBatch bounds how much output a Reader collects before it lets a batch
// go regardless of what is held back.
const maxBatch = 256 << 10

// NewReader returns a streaming replacer over src.
func NewReader(src io.Reader, r *Replacer, hit func(name string)) *Reader {
	return &Reader{src: Stream{r: r, hit: hit}, in: src, buf: make([]byte, 32*1024)}
}

// Whole makes the reader collect the source until its end, or until
// maxBatch bytes of output, before handing anything out. Use it for bodies
// that are not streams (their length was known), so that how the server
// split its writes cannot show either.
func (sr *Reader) Whole() *Reader {
	sr.whole = true
	return sr
}

func (sr *Reader) Read(p []byte) (int, error) {
	for {
		if sr.err != nil && len(sr.src.pending) > 0 {
			// Source ended, cleanly or not: nothing more can complete a
			// match, so the held bytes join the batch.
			sr.out = append(sr.out, sr.src.Flush()...)
		}
		if len(sr.out) > 0 && (sr.draining || sr.err != nil || len(sr.out) >= maxBatch ||
			!sr.whole && len(sr.src.pending) == 0) {
			sr.draining = true
			n := copy(p, sr.out)
			sr.out = sr.out[n:]
			if len(sr.out) == 0 {
				sr.out, sr.draining = nil, false
			}
			return n, nil
		}
		if sr.err != nil {
			return 0, sr.err
		}
		n, err := sr.in.Read(sr.buf)
		if n > 0 {
			sr.out = append(sr.out, sr.src.Push(sr.buf[:n])...)
		}
		if err != nil {
			sr.err = err
		}
	}
}

// Stream replaces matches in data that arrives in pieces, such as a
// response body or the frames of one WebSocket message.
type Stream struct {
	r       *Replacer
	hit     func(string)
	pending []byte // input not yet final
}

// NewStream returns an empty stream.
func NewStream(r *Replacer, hit func(name string)) *Stream { return &Stream{r: r, hit: hit} }

// Push adds b and returns the output that can no longer change. A match is
// final once no possible match (complete or still arriving) starts before
// it or at the same byte with a longer secret. Unfinished matches can only
// start in the held tail, so a complete match before the tail is final.
func (s *Stream) Push(b []byte) []byte {
	s.pending = append(s.pending, b...)
	if s.r.Empty() {
		out := s.pending
		s.pending = nil
		return out
	}
	var out []byte
	pos := 0
	for {
		rest := s.pending[pos:]
		q := len(rest) - s.r.heldTail(rest)
		idx, pr := s.r.next(rest)
		if pr != nil && idx < q {
			out = append(out, rest[:idx]...)
			out = append(out, pr.To...)
			if s.hit != nil {
				s.hit(pr.Name)
			}
			pos += idx + len(pr.From)
			continue
		}
		out = append(out, rest[:q]...)
		s.pending = append(s.pending[:0:0], rest[q:]...)
		return out
	}
}

// Flush returns everything still held, with whole matches replaced. The
// held bytes are passed on as they are, even when they could be the start
// of a secret: changing or dropping them only when they match would tell
// an agent, through a server that echoes its input, whether a guess is the
// start of a secret, and so let it rebuild one a character at a time.
func (s *Stream) Flush() []byte {
	out := s.r.Replace(s.pending, s.hit)
	s.pending = nil
	return out
}

// Close closes src if it is an io.Closer.
func (sr *Reader) Close() error {
	if c, ok := sr.in.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

// Pairs returns a copy of the replacer's pairs.
func (r *Replacer) Pairs() []Pair {
	if r == nil {
		return nil
	}
	return append([]Pair(nil), r.pairs...)
}
