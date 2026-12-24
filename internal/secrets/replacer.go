// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Package secrets holds the placeholder and secret store and the byte
// replacer that swaps placeholders for secrets on the way out and secrets
// for placeholders on the way back.
package secrets

import (
	"bytes"
	"io"
	"slices"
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
	pairs      []Pair
	maxFrom    int
	breaks     [256]bool // see setBreaks
	emptyLines [][]byte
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
	r.setBreaks()
	return r
}

// Without returns the replacer without the pairs whose name leave picks.
func (r *Replacer) Without(leave func(name string) bool) *Replacer {
	if r.Empty() || !slices.ContainsFunc(r.pairs, func(p Pair) bool { return leave(p.Name) }) {
		return r
	}
	return NewReplacer(slices.DeleteFunc(slices.Clone(r.pairs), func(p Pair) bool { return leave(p.Name) }))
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

// Reader wraps src and replaces matches as bytes stream through, including
// matches split across reads. See Stream for what it holds back.
type Reader struct {
	src Stream
	in  io.Reader
	out []byte // output ready to hand out
	buf []byte
	err error // sticky error from in
}

// NewReader returns a streaming replacer over src.
func NewReader(src io.Reader, r *Replacer, hit func(name string)) *Reader {
	return &Reader{src: Stream{r: r, hit: hit}, in: src, buf: make([]byte, 32*1024)}
}

func (sr *Reader) Read(p []byte) (int, error) {
	for {
		if len(sr.out) > 0 {
			n := copy(p, sr.out)
			sr.out = sr.out[n:]
			return n, nil
		}
		if sr.err != nil {
			return 0, sr.err
		}
		n, err := sr.in.Read(sr.buf)
		sr.out = sr.src.Push(sr.buf[:n])
		if err != nil {
			sr.err = err
			if err == io.EOF {
				sr.out = append(sr.out, sr.src.Flush()...)
			}
			// After any other error, the data was cut off, maybe in the middle
			// of a secret. What is held back is then dropped, whatever it is.
		}
	}
}

// Close closes the source if it is an io.Closer.
func (sr *Reader) Close() error {
	if c, ok := sr.in.(io.Closer); ok {
		return c.Close()
	}
	return nil
}

// Stream replaces matches in data that arrives in pieces, such as a
// response body or the frames of one WebSocket message.
//
// It holds back the end of what it has read, because a secret could start
// there: everything after the last break, which is a byte or a pair of line
// ends that is in no secret (see breaks), but at most the length of the
// longest pattern minus one. That goes out with more input or at the end of
// the data, however long that takes. So events and lines go out at once, and a
// server that pauses in the middle of a secret does not show its start.
//
// What is held back depends only on the breaks and the sizes of the input,
// never on whether it could start a secret. Otherwise a prompt-injected agent
// that has a server echo a guess could learn from the pieces, or from the
// wait, whether the guess starts a secret, and so find one a character at a
// time. Only a whole secret changes the output.
type Stream struct {
	r       *Replacer
	hit     func(string)
	pending []byte // input not yet sent
}

// NewStream returns an empty stream.
func NewStream(r *Replacer, hit func(name string)) *Stream { return &Stream{r: r, hit: hit} }

// Push adds b and returns the output that can no longer change, with whole
// matches replaced.
func (s *Stream) Push(b []byte) []byte {
	s.pending = append(s.pending, b...)
	if s.r.Empty() {
		return s.Flush()
	}
	limit := max(len(s.pending)-s.r.maxFrom+1, 0)
	from := max(limit-3, 0) // an empty line may begin before the limit
	limit = max(limit, from+s.r.lastBreak(s.pending[from:]))
	var out []byte
	pos := 0
	for pos < limit {
		// A match that starts before the limit is whole, and so is any longer
		// one that starts at the same byte.
		idx, pr := s.r.next(s.pending[pos:])
		if pr == nil || pos+idx >= limit {
			break
		}
		out = append(append(out, s.pending[pos:pos+idx]...), pr.To...)
		if s.hit != nil {
			s.hit(pr.Name)
		}
		pos += idx + len(pr.From)
	}
	if pos < limit {
		out = append(out, s.pending[pos:limit]...)
		pos = limit
	}
	s.pending = append([]byte(nil), s.pending[pos:]...)
	return out
}

// Flush returns everything still held, with whole matches replaced, at the
// end of the data. The start of a secret is passed on as it is: changing it
// would tell an agent whether its guess is one.
func (s *Stream) Flush() []byte {
	out := s.r.Replace(s.pending, s.hit)
	s.pending = nil
	return out
}

// setBreaks finds what cannot be part of a secret, so that whatever comes
// before it can go out. Only bytes that are no visible ASCII characters, such
// as spaces and line ends, are looked at: which of the others a secret has is
// nobody's business. A secret of several lines, such as a private key, leaves
// the empty line, which ends an event in an event stream.
func (r *Replacer) setBreaks() {
	for i := range r.breaks {
		r.breaks[i] = i <= ' ' || i > '~'
	}
	for _, p := range r.pairs {
		for _, b := range p.From {
			r.breaks[b] = false
		}
	}
	for _, b := range []string{"\n\n", "\r\n\r\n"} {
		ok := true
		for _, p := range r.pairs {
			ok = ok && !bytes.Contains(p.From, []byte(b))
			for i := 1; i < len(b); i++ {
				ok = ok && !bytes.HasPrefix(p.From, []byte(b[i:]))
			}
		}
		if ok {
			r.emptyLines = append(r.emptyLines, []byte(b))
		}
	}
}

// lastBreak returns where the last break in b ends, or 0.
func (r *Replacer) lastBreak(b []byte) int {
	end := 0
	for i := len(b); i > 0 && end == 0; i-- {
		if r.breaks[b[i-1]] {
			end = i
		}
	}
	for _, l := range r.emptyLines {
		if i := bytes.LastIndex(b, l); i >= 0 {
			end = max(end, i+len(l))
		}
	}
	return end
}

// Pairs returns a copy of the replacer's pairs.
func (r *Replacer) Pairs() []Pair {
	if r == nil {
		return nil
	}
	return append([]Pair(nil), r.pairs...)
}
