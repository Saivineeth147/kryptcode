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

// ansiQuote stands for a quote that opened with $', where \' is a quote mark
// and does not close it. It closes at a ' like an ordinary one.
const ansiQuote = '$'

// opensAnsi reports whether s, outside quotes, starts such a quote.
func opensAnsi(s string) bool { return strings.HasPrefix(s, "$'") }

// closesQuote reports whether c ends the quote that is open.
func closesQuote(c, quote byte) bool {
	return c == quote && quote != ansiQuote || c == '\'' && quote == ansiQuote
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
		if top == ansiQuote {
			switch c {
			case '\\':
				i++
			case '\'':
				q.pop()
			}
			continue
		}
		if n := bracedLen(line[i:]); n > 0 {
			i += n - 1
			continue
		}
		switch {
		case top != '"' && opensAnsi(line[i:]):
			q.stack = append(q.stack, ansiQuote)
			i++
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
	for {
		s = strings.TrimLeft(s, " \t\r\n")
		if s == "" {
			return raw, plain
		}
		end, _ := wordEnd(s)
		word := s[:end]
		s = s[end:]
		raw = append(raw, word)
		if opensAnsi(word) {
			word = word[1:]
		}
		plain = append(plain, unglue(strings.Trim(word, `"'`)))
	}
}

var gluedRe = regexp.MustCompile(`([\w=-])["']{1,2}([\w-])`)

// unglue takes out quotes in the middle of a name or an option, which a shell
// drops, as in --yo"lo".
func unglue(s string) string {
	if !strings.ContainsAny(s, `"'`) {
		return s
	}
	s = gluedRe.ReplaceAllString(s, "$1$2")
	return gluedRe.ReplaceAllString(s, "$1$2") // where two matches share a letter
}

// wordEnd finds the end of the word that s starts with, and whether its
// quotes close.
func wordEnd(s string) (int, bool) {
	var quote byte
	for i := 0; i < len(s); i++ {
		if quote == 0 && strings.IndexByte(" \t\r\n", s[i]) >= 0 {
			return i, true
		}
		if quote != '\'' && quote != ansiQuote {
			if n := bracedLen(s[i:]); n > 0 {
				i += n - 1
				continue
			}
		}
		switch c := s[i]; {
		case quote == 0 && opensAnsi(s[i:]):
			quote = ansiQuote
			i++
		case c == '\\' && quote != '\'':
			i++
		case quote != 0:
			if closesQuote(c, quote) {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		}
	}
	return len(s), quote == 0
}
