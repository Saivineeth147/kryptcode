// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"regexp"
	"strings"
)

// maxJoin is how many lines one command may span in quotes. It bounds the
// work on a script whose quotes never close.
const maxJoin = 500

// maxOpen is how many commands of a script may have quotes that never close.
const maxOpen = 100

// maxBraces is the longest ${ } or ${{ }} read as one.
const maxBraces = 4 << 10

// heredocRe finds the word that ends a here-document, not a <<< string.
var heredocRe = regexp.MustCompile(`(?:^|[^<])<<-?\s*['"\\]?([A-Za-z_][A-Za-z0-9_.-]*)['"]?`)

// blankHeredocs empties the bodies of here-documents, end words included,
// and keeps every other line at its number. A "<<" with no line that ends
// it is something else, such as a shift.
func blankHeredocs(lines []string) []string {
	out := make([]string, len(lines))
	last := map[string]int{} // the last line that is each word
	for i, l := range lines {
		last[strings.TrimSpace(l)] = i
	}
	for i := 0; i < len(lines); i++ {
		out[i] = lines[i]
		if strings.HasPrefix(strings.TrimSpace(lines[i]), "#") {
			continue
		}
		for _, m := range heredocRe.FindAllStringSubmatch(lines[i], -1) {
			if last[m[1]] <= i {
				continue
			}
			for i++; strings.TrimSpace(lines[i]) != m[1]; i++ {
			}
		}
	}
	return out
}

// joinCommand gives the command that starts at line i and the last line it
// takes up: lines that end in a continuation mark, and lines inside quotes.
// tries is how often it may still look for the end of quotes in vain.
func joinCommand(lines []string, i int, tries *int) (string, int) {
	for _, inQuotes := range []bool{true, false} {
		if inQuotes && *tries <= 0 {
			continue
		}
		var b strings.Builder
		var q quotes
		for j := i; j < len(lines) && j < i+maxJoin; j++ {
			l, more := continued(lines[j])
			b.WriteString(l)
			if inQuotes {
				q.read(l)
			}
			switch {
			case q.open():
				b.WriteString("\n")
			case more:
				b.WriteString(" ")
			default:
				return b.String(), j
			}
			if !inQuotes && j == len(lines)-1 {
				return b.String(), j
			}
		}
		*tries--
	}
	return lines[i], i
}

// continued cuts the mark that carries a command on to the next line: \ in
// shells, ` in PowerShell and ^ in cmd.
func continued(l string) (string, bool) {
	t := strings.TrimRight(l, " \t\r")
	if s, ok := strings.CutSuffix(t, `\`); ok {
		return s, true
	}
	for _, mark := range []string{" `", " ^"} {
		if s, ok := strings.CutSuffix(t, mark); ok {
			return s, true
		}
	}
	return t, false
}

// quotes follows the quotes of a shell script, and $( ) inside them.
type quotes struct{ stack []byte }

func (q *quotes) top() byte {
	if len(q.stack) == 0 {
		return 0
	}
	return q.stack[len(q.stack)-1]
}

func (q *quotes) pop() { q.stack = q.stack[:len(q.stack)-1] }

// open reports whether the text so far ends inside quotes.
func (q *quotes) open() bool {
	for _, c := range q.stack {
		if c != '(' {
			return true
		}
	}
	return false
}

func (q *quotes) read(line string) {
	for i := 0; i < len(line); i++ {
		c, top := line[i], q.top()
		if top == '\'' {
			if c == '\'' {
				q.pop()
			}
			continue
		}
		if n := bracedLen(line[i:]); n > 0 {
			i += n - 1
			continue
		}
		switch {
		case c == '\\':
			i++
		case c == '$' && i+1 < len(line) && line[i+1] == '(':
			q.stack = append(q.stack, '(')
			i++
		case top == '"':
			if c == '"' {
				q.pop()
			}
		case c == '"' || c == '\'':
			q.stack = append(q.stack, c)
		case c == '(' && top == '(':
			q.stack = append(q.stack, '(')
		case c == ')' && top == '(':
			q.pop()
		case c == '#' && (i == 0 || strings.IndexByte(" \t;", line[i-1]) >= 0):
			return
		}
	}
}

// bracedLen is the length of the ${{ expression }} or ${variable} that s
// starts with, or 0. One that runs a command, ${x:-$(cmd)}, is not taken.
func bracedLen(s string) int {
	if !strings.HasPrefix(s, "${") {
		return 0
	}
	s = s[:min(len(s), maxBraces)]
	if strings.HasPrefix(s, "${{") {
		if n := strings.Index(s, "}}"); n > 0 {
			return n + 2
		}
		return 0
	}
	n := strings.IndexByte(s, '}')
	if n < 0 || strings.Contains(s[:n], "$(") || strings.Contains(s[:n], "`") {
		return 0
	}
	return n + 1
}

// splitWords splits a simple command at white space outside quotes and
// expressions. raw is each word as written, plain the word without the
// quotes around it.
func splitWords(s string) (raw, plain []string) {
	start := -1
	var quote byte
	for i := 0; i <= len(s); i++ {
		if i == len(s) || quote == 0 && strings.IndexByte(" \t\r\n", s[i]) >= 0 {
			if start >= 0 {
				raw = append(raw, s[start:i])
				plain = append(plain, strings.Trim(s[start:i], `"'`))
				start = -1
			}
			continue
		}
		if start < 0 {
			start = i
		}
		if quote != '\'' {
			if n := bracedLen(s[i:]); n > 0 {
				i += n - 1
				continue
			}
		}
		switch c := s[i]; {
		case c == '\\' && quote != '\'':
			if i+1 < len(s) {
				i++
			}
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		}
	}
	return raw, plain
}
