// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Saivineeth147/kryptcode/internal/secrets"
)

// Needles returns every form of every secret the scan looks for: the forms
// the gateway scrubs from responses, plus git's Basic auth header value.
func Needles(names, values []string) []secrets.Pair {
	var pairs []secrets.Pair
	for i, v := range values {
		if i >= len(names) || len(v) < 8 {
			continue
		}
		name := names[i]
		forms := secrets.Variants([]byte(v))
		for _, user := range []string{"x-access-token:", "git:", "token:"} {
			forms = append(forms, []byte(base64.StdEncoding.EncodeToString([]byte(user+v))))
		}
		for _, f := range forms {
			pairs = append(pairs, secrets.Pair{Name: name, From: f, To: []byte("[secret]")})
		}
	}
	return pairs
}

// packed are the first bytes of compressed files and archives. The scan
// reads them as they are, so a secret inside one is not found.
var packed = [][]byte{
	{0x1f, 0x8b}, []byte("PK\x03\x04"), {0x28, 0xb5, 0x2f, 0xfd}, []byte("\xfd7zXZ"), []byte("BZh"), []byte("7z\xbc\xaf"), {0x04, 0x22, 0x4d, 0x18},
}

var errTime = errors.New("out of time")

// search looks for secrets in everything this user can read. What it can't
// answer for is a gap, and with one the search is not complete.
type search struct {
	w        io.Writer
	rep      *secrets.Replacer
	overlap  int // what two pieces of a file share
	deadline time.Time
	since    int64
	skip     map[string]bool
	buf      []byte

	found                               bool
	files, older, denied, zipped, procs int
	timeUp                              bool
	gaps                                int
}

// maxGapLines is how many gaps are printed by name.
const maxGapLines = 20

// show makes a path safe to print: no secret and no line break.
func (s *search) show(p string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s.rep.ReplaceString(p, nil))
}

func (s *search) report(where string, hits []string) {
	s.found = true
	slices.Sort(hits)
	fmt.Fprintf(s.w, "FOUND %s (%s)\n", where, strings.Join(slices.Compact(hits), ", "))
}

func (s *search) gap(p string, why any) {
	s.gaps++
	if s.gaps <= maxGapLines {
		fmt.Fprintf(s.w, "NOT SEARCHED %s (%v)\n", s.show(p), why)
	}
}

// failed sorts an error for p. A file that is gone holds nothing, and one
// that this user may not read is out of its reach, unless it owns the file
// and could change that, or is root.
func (s *search) failed(p string, info fs.FileInfo, err error) {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	switch {
	case errors.Is(err, errTime):
		s.timeUp = true
	case errors.Is(err, fs.ErrNotExist):
	case !errors.Is(err, fs.ErrPermission):
		s.gap(p, err)
	case info != nil && info.Mode().IsRegular() && info.Size() == 0:
		s.denied++
	case os.Geteuid() == 0 || ownFile(info):
		s.gap(p, err)
	default:
		s.denied++
	}
}

// file reads f to its end in pieces that overlap, so size does not matter.
func (s *search) file(p string, f *os.File) error {
	var hits []string
	var tail []byte
	var at, dataEnd int64
	for first := true; ; first = false {
		if time.Now().After(s.deadline) {
			return errTime
		}
		if at >= dataEnd {
			// Step over the holes of a sparse file: they are zeros.
			start, end, ok := nextData(f, at)
			if !ok {
				dataEnd = 1<<63 - 1
			} else {
				if start > at {
					tail = tail[:0]
				}
				at, dataEnd = start, end
			}
		}
		n := copy(s.buf, tail)
		limit := min(int64(len(s.buf)-n), max(dataEnd-at, 1))
		got, err := f.Read(s.buf[n : n+int(limit)])
		if got > 0 {
			at += int64(got)
			piece := s.buf[:n+got]
			if first && slices.ContainsFunc(packed, func(m []byte) bool { return bytes.HasPrefix(piece, m) }) {
				s.zipped++
			}
			if h := s.rep.Contains(piece); len(h) > 0 {
				slices.Sort(h)
				hits = append(hits, slices.Compact(h)...)
				slices.Sort(hits)
				hits = slices.Compact(hits)
			}
			tail = append(tail[:0], piece[max(0, len(piece)-s.overlap):]...)
		}
		if err != nil {
			if len(hits) > 0 {
				s.report(s.show(p), hits)
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// name looks at the name of p, and at what p leads to if it is a link.
func (s *search) name(p string, link bool) {
	if hits := s.rep.Contains([]byte(p)); len(hits) > 0 && len(s.rep.Contains([]byte(filepath.Dir(p)))) == 0 {
		s.report("in the name "+s.show(p), hits)
	}
	if !link {
		return
	}
	if to, err := os.Readlink(p); err == nil {
		if hits := s.rep.Contains([]byte(to)); len(hits) > 0 {
			s.report("in the target of the link "+s.show(p), hits)
		}
	}
}

func (s *search) walk(root string) {
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if time.Now().After(s.deadline) {
			s.timeUp = true
			return filepath.SkipAll
		}
		var info fs.FileInfo
		if d != nil {
			info, _ = d.Info()
		}
		if err != nil {
			s.failed(p, info, err)
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		s.name(p, d.Type()&fs.ModeSymlink != 0)
		if d.IsDir() {
			if s.skip[filepath.Clean(p)] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if info != nil && s.since > 0 && unchangedSince(info, s.since) {
			s.older++
			return nil
		}
		f, err := openFile(p)
		if err != nil {
			s.failed(p, info, err)
			return nil
		}
		defer f.Close()
		if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
			return nil // something else took its place
		}
		s.files++
		if err := s.file(p, f); err != nil {
			s.failed(p, info, err)
		}
		return nil
	})
	if err != nil {
		s.gap(root, err)
	}
}

// processes looks at the environment and command line of every process this
// user can see, and at deleted files that they still hold open.
func (s *search) processes() {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		s.gap("/proc", err)
	}
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		dir := "/proc/" + e.Name() + "/"
		for _, part := range []string{"environ", "cmdline"} {
			b, err := os.ReadFile(dir + part)
			if err != nil {
				continue // ended, or another user's
			}
			s.procs++
			if hits := s.rep.Contains(b); len(hits) > 0 {
				s.report(dir+part, hits)
			}
		}
		fds, _ := os.ReadDir(dir + "fd")
		for _, fd := range fds {
			p := dir + "fd/" + fd.Name()
			if to, err := os.Readlink(p); err != nil || !strings.HasSuffix(to, " (deleted)") {
				continue
			}
			if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() {
				continue
			}
			f, err := os.Open(p)
			if err != nil {
				continue
			}
			s.files++
			if err := s.file(p, f); err != nil {
				s.failed(p, nil, err)
			}
			_ = f.Close()
		}
	}
}

// cmdScan reads NAME=VALUE lines from stdin (the real secrets) and looks
// for any form of them in the files under the given roots, in their names
// and, with -proc, in the processes this user can see. It prints where it
// found something, never what. The last line starts with "scan complete"
// only when nothing in its reach was left out but what the flags name.
func cmdScan(args []string, stdin io.Reader, w io.Writer) (bool, error) {
	fl := flag.NewFlagSet("scan", flag.ContinueOnError)
	proc := fl.Bool("proc", false, "also search every process this user can see")
	budget := fl.Duration("timeout", 3*time.Minute, "stop after this long (reported as incomplete)")
	since := fl.Int64("since", 0, "leave out files on the root file system that did not change after this Unix time")
	var skip multi
	fl.Var(&skip, "skip", "directory to leave out; repeatable")
	if err := fl.Parse(args); err != nil {
		return false, err
	}
	var names, values []string
	sc := bufio.NewScanner(stdin)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		n, v, ok := strings.Cut(sc.Text(), "=")
		if ok && v != "" {
			names, values = append(names, n), append(values, v)
		}
	}
	if err := sc.Err(); err != nil {
		return false, err
	}
	if len(values) == 0 {
		return false, errors.New("no secrets on stdin")
	}
	for i, v := range values {
		if len(v) < 8 {
			return false, fmt.Errorf("secret %s is too short to search for", names[i])
		}
	}
	s := &search{w: w, rep: secrets.NewReplacer(Needles(names, values)), deadline: time.Now().Add(*budget), since: *since, skip: map[string]bool{"/proc": true, "/sys": true, "/dev": true}}
	for _, p := range s.rep.Pairs() {
		s.overlap = max(s.overlap, len(p.From)-1)
	}
	s.buf = make([]byte, s.overlap+1<<20)
	for _, d := range skip {
		s.skip[filepath.Clean(d)] = true
	}
	for _, root := range fl.Args() {
		s.walk(root)
	}
	if *proc {
		s.processes()
	}
	state := "complete"
	if s.timeUp || s.gaps > 0 {
		var why []string
		if s.timeUp {
			why = append(why, fmt.Sprintf("stopped after %s", *budget))
		}
		if s.gaps > 0 {
			why = append(why, fmt.Sprintf("%d could not be read", s.gaps))
		}
		state = "INCOMPLETE (" + strings.Join(why, ", ") + ")"
	}
	fmt.Fprintf(w, "scan %s: %d files read (%d compressed, not unpacked), %d unchanged since the start, %d out of this user's reach, %d process files read, secrets found: %v\n", state, s.files, s.zipped, s.older, s.denied, s.procs, s.found)
	return s.found, nil
}
