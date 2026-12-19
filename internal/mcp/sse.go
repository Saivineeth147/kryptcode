// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bufio"
	"bytes"
	"errors"
	"io"
)

// SSEFilter rewrites the data of each server-sent event with f and passes
// everything else through. Events are handled one at a time, so streaming
// keeps working. An event longer than max is passed through unchanged,
// along with the rest of the stream.
type SSEFilter struct {
	br      *bufio.Reader
	f       func([]byte) ([]byte, bool)
	max     int
	out     bytes.Buffer
	raw     bytes.Buffer // the current event as received
	other   bytes.Buffer // its lines other than data
	data    [][]byte
	passing bool
	err     error
}

// NewSSEFilter wraps r. f returns the new data and whether it changed.
func NewSSEFilter(r io.Reader, limit int, f func([]byte) ([]byte, bool)) *SSEFilter {
	return &SSEFilter{br: bufio.NewReaderSize(r, limit), f: f, max: limit}
}

func (s *SSEFilter) Read(p []byte) (int, error) {
	for s.out.Len() == 0 && s.err == nil {
		s.step()
	}
	if s.out.Len() > 0 {
		return s.out.Read(p)
	}
	return 0, s.err
}

func (s *SSEFilter) step() {
	if s.passing {
		buf := make([]byte, 32<<10)
		n, err := s.br.Read(buf)
		s.out.Write(buf[:n])
		s.err = err
		return
	}
	line, err := s.br.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) || s.raw.Len()+len(line) > s.max {
		s.out.Write(s.raw.Bytes())
		s.out.Write(line)
		s.reset()
		s.passing = true
		return
	}
	s.raw.Write(line)
	if err != nil {
		s.out.Write(s.raw.Bytes()) // an unfinished event: clients drop it
		s.reset()
		s.err = err
		return
	}
	body := bytes.TrimRight(line, "\r\n")
	switch {
	case len(body) == 0:
		s.dispatch()
	case bytes.HasPrefix(body, []byte("data:")):
		v := body[len("data:"):]
		v = bytes.TrimPrefix(v, []byte(" "))
		s.data = append(s.data, append([]byte(nil), v...))
	default:
		s.other.Write(body)
		s.other.WriteByte('\n')
	}
}

func (s *SSEFilter) dispatch() {
	if len(s.data) > 0 {
		if nd, changed := s.f(bytes.Join(s.data, []byte("\n"))); changed {
			s.out.Write(s.other.Bytes())
			for _, l := range bytes.Split(nd, []byte("\n")) {
				s.out.WriteString("data: ")
				s.out.Write(l)
				s.out.WriteByte('\n')
			}
			s.out.WriteByte('\n')
			s.reset()
			return
		}
	}
	s.out.Write(s.raw.Bytes())
	s.reset()
}

func (s *SSEFilter) reset() {
	s.raw.Reset()
	s.other.Reset()
	s.data = s.data[:0]
}
