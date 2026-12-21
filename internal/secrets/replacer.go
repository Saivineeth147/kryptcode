// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Package secrets holds the placeholder and secret store and the byte
// replacer that swaps placeholders for secrets on the way out and secrets
// for placeholders on the way back.
package secrets

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"time"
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

// IdleRelease is how long a live stream may pause before the bytes held back
// at its end go out anyway.
const IdleRelease = 50 * time.Millisecond

// Reader wraps src and replaces matches as bytes stream through, including
// matches split across reads.
//
// It always holds back the last (longest pattern - 1) bytes it has read,
// whether or not they could start a secret, and lets them go when more
// input arrives or the source ends (or, in live mode, after IdleRelease
// with no input). So the size and timing of each piece it hands out depend
// only on the sizes and timing of the input, never on its content: a
// prompt-injected agent that has a server echo a guess cannot learn from
// the pieces whether the guess starts a secret. Only a whole secret changes
// the output.
type Reader struct {
	src Stream
	in  io.Reader
	out []byte // output ready to hand out
	buf []byte
	err error // sticky error from src

	idle   time.Duration // live mode: release the held tail after this pause
	chunks chan chunk
	done   chan struct{}
	stop   sync.Once
	start  sync.Once
	pumped chan struct{} // closed when the pump goroutine has returned
	last   time.Time     // when the last input arrived
}

type chunk struct {
	b   []byte
	err error
}

// NewReader returns a streaming replacer over src. It holds the last
// bytes until more input arrives or src ends, so it suits data that always
// ends, such as request bodies.
func NewReader(src io.Reader, r *Replacer, hit func(name string)) *Reader {
	return &Reader{src: Stream{r: r, hit: hit}, in: src, buf: make([]byte, 32*1024)}
}

// NewLiveReader is NewReader for responses that may stay open, such as
// server-sent events: when src pauses for idle, the held bytes go out. It
// reads src in a goroutine from the first Read on; Close stops it. Reading
// src can change shared state when src ends (an HTTP response body fills in
// the response's trailers), so nothing reads ahead before the first Read,
// and Close returns only once that goroutine is done.
func NewLiveReader(src io.Reader, r *Replacer, hit func(name string), idle time.Duration) *Reader {
	sr := NewReader(src, r, hit)
	if !r.Empty() && idle > 0 {
		sr.idle, sr.chunks, sr.done, sr.pumped = idle, make(chan chunk), make(chan struct{}), make(chan struct{})
	}
	return sr
}

func (sr *Reader) pump() {
	defer close(sr.pumped)
	for {
		buf := make([]byte, 32*1024)
		n, err := sr.in.Read(buf)
		select {
		case sr.chunks <- chunk{buf[:n], err}:
		case <-sr.done:
			return
		}
		if err != nil {
			return
		}
	}
}

func (sr *Reader) Read(p []byte) (int, error) {
	for {
		if len(sr.out) > 0 {
			n := copy(p, sr.out)
			sr.out = sr.out[n:]
			return n, nil
		}
		if sr.err != nil {
			// Source ended, cleanly or not: nothing more can complete a match.
			if out := sr.src.Flush(); len(out) > 0 {
				sr.out = out
				continue
			}
			return 0, sr.err
		}
		var b []byte
		var err error
		if sr.chunks == nil {
			var n int
			n, err = sr.in.Read(sr.buf)
			b = sr.buf[:n]
		} else {
			sr.start.Do(func() { go sr.pump() })
			var wait <-chan time.Time
			var t *time.Timer
			if sr.src.Holding() {
				t = time.NewTimer(time.Until(sr.last.Add(sr.idle)))
				wait = t.C
			}
			var released bool
			select {
			case c := <-sr.chunks:
				b, err = c.b, c.err
				sr.last = time.Now()
			case <-wait:
				released = true
			case <-sr.done:
				if t != nil {
					t.Stop()
				}
				return 0, errReaderClosed
			}
			if t != nil {
				t.Stop()
			}
			if released {
				sr.out = sr.src.Release()
				continue
			}
		}
		if len(b) > 0 {
			sr.out = sr.src.Push(b)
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
	pending []byte // input not yet sent
	carry   []byte // bytes already sent unchanged (by Release) that could still start a secret
}

// NewStream returns an empty stream.
func NewStream(r *Replacer, hit func(name string)) *Stream { return &Stream{r: r, hit: hit} }

// Holding reports whether input is held back.
func (s *Stream) Holding() bool { return len(s.pending) > 0 }

// Push adds b and returns the output that can no longer change: all but the
// last (longest pattern - 1) bytes of the input so far, with whole matches
// replaced. How much it returns does not depend on what the bytes are,
// except where a whole secret was replaced.
func (s *Stream) Push(b []byte) []byte {
	s.pending = append(s.pending, b...)
	return s.run(false)
}

// Release returns everything held, with whole matches replaced, when the
// source pauses. The held bytes go out as they are, even when they could
// be the start of a secret; if later input completes that secret, the rest
// of it is replaced by the placeholder.
func (s *Stream) Release() []byte { return s.run(true) }

// Flush returns everything still held, with whole matches replaced, at the
// end of the data. As with Release, the held bytes are passed on as they
// are: changing or dropping them only when they match would tell an agent,
// through a server that echoes its input, whether a guess is the start of a
// secret, and so let it rebuild one a character at a time.
func (s *Stream) Flush() []byte {
	out := s.run(true)
	s.carry = nil
	return out
}

// run replaces matches in carry+pending and returns the new output. Unless
// final, it keeps the last maxFrom-1 bytes, and replaces only matches that
// start early enough for every pattern to fit in the input so far, so a
// longer secret starting at the same byte cannot be missed.
func (s *Stream) run(final bool) []byte {
	if s.r.Empty() {
		out := s.pending
		s.pending = nil
		return out
	}
	hold := s.r.maxFrom - 1
	off := len(s.carry)
	data := make([]byte, 0, off+len(s.pending))
	data = append(append(data, s.carry...), s.pending...)
	limit := len(data)
	if !final {
		limit = max(len(data)-hold, off)
	}
	var out []byte
	pos, lastEnd := 0, 0
	for {
		idx, pr := s.r.next(data[pos:])
		if pr == nil {
			break
		}
		at, end := pos+idx, pos+idx+len(pr.From)
		if !final && at >= len(data)-hold {
			break // a longer pattern could still start here
		}
		if end <= off {
			pos = end // inside bytes already sent; cannot happen, as those had no whole match
			continue
		}
		if start := max(pos, off); at > start {
			out = append(out, data[start:at]...)
		}
		out = append(out, pr.To...)
		if s.hit != nil {
			s.hit(pr.Name)
		}
		pos, lastEnd = end, end
	}
	start, stop := max(pos, off), max(limit, pos)
	if start < limit {
		out = append(out, data[start:limit]...)
	}
	s.pending = append([]byte(nil), data[stop:]...)
	// Keep the sent bytes that a later match could still start in.
	s.carry = nil
	if c := max(lastEnd, len(data)-hold, 0); c < stop {
		s.carry = append([]byte(nil), data[c:stop]...)
	}
	return out
}

// Close stops a live reader and closes src if it is an io.Closer.
func (sr *Reader) Close() error {
	if sr.done != nil {
		sr.stop.Do(func() { close(sr.done) })
	}
	var err error
	c, closer := sr.in.(io.Closer)
	if closer {
		err = c.Close()
	}
	if sr.pumped != nil {
		started := true
		sr.start.Do(func() { started = false }) // no pump from here on
		if started && closer {
			// The source is closed, so the pump's read returns. Wait a bounded
			// time in case a source does not unblock on Close.
			t := time.NewTimer(pumpStopWait)
			select {
			case <-sr.pumped:
			case <-t.C:
			}
			t.Stop()
		}
	}
	return err
}

// errReaderClosed is what Read returns after Close.
var errReaderClosed = errors.New("secrets: read after close")

// pumpStopWait bounds how long Close waits for the read goroutine.
var pumpStopWait = 5 * time.Second

// Pairs returns a copy of the replacer's pairs.
func (r *Replacer) Pairs() []Pair {
	if r == nil {
		return nil
	}
	return append([]Pair(nil), r.pairs...)
}
