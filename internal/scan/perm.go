// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"regexp"
	"strings"
)

// How a permission check's result is followed. A stop or an output only
// counts on the branch a failed (or passed) check takes; anything the
// scan can't place on such a branch is left out, and the finding is
// reported as unclear.

var (
	cmpOpRe     = regexp.MustCompile(`\s(==?|!=)\s`)
	assignSubRe = regexp.MustCompile(`(?:^|[\s;&|(])(?:export\s+|local\s+|readonly\s+|declare\s+)?([A-Za-z_]\w*)=["']?\$\(`)
	caseHeadRe  = regexp.MustCompile(`^case\s+(.*?)\s+in(\s+(.*))?$`)
	armRe       = regexp.MustCompile(`^\(?\s*([^()]*?)\s*\)\s*(.*)$`)
	allowRoleRe = regexp.MustCompile(`\b(admin|write|maintain)\b`)
	denyRoleRe  = regexp.MustCompile(`\b(read|none|triage)\b`)
	opSplitRe   = regexp.MustCompile(`\|\||&&`)
	// posValRe is a value an output gate may test for.
	posValRe = regexp.MustCompile(`^(true|yes|1|ok|allowed|allow|granted)$`)
)

// permVars lists shell variables set from a permission lookup, or from
// another such variable.
func permVars(run string) []string {
	var vars []string
	has := map[string]bool{}
	for pass := 0; pass < 3; pass++ {
		for _, line := range strings.Split(run, "\n") {
			refs := permAPIRe.MatchString(line)
			for v := range byName(has) {
				if refsVar(line, []string{v}) {
					refs = true
				}
			}
			if !refs {
				continue
			}
			for _, m := range assignSubRe.FindAllStringSubmatch(line, -1) {
				if !has[m[1]] {
					has[m[1]] = true
					vars = append(vars, m[1])
				}
			}
		}
	}
	return vars
}

func refsVar(x string, vars []string) bool {
	for _, v := range vars {
		if regexp.MustCompile(`\$\{?` + regexp.QuoteMeta(v) + `\b`).MatchString(x) {
			return true
		}
	}
	return false
}

// permTest reports whether x tests the permission value: a grep -q on the
// lookup or a permission variable, or a [ ], [[ ]] or test comparison of
// one. deny is true when the test passes for users without permission.
func permTest(x string, vars []string) (ok, deny bool) {
	t := strings.TrimSpace(x)
	t = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(t, "if "), "elif "))
	neg := strings.HasPrefix(t, "!")
	t = strings.TrimSpace(strings.TrimPrefix(t, "!"))
	if !permAPIRe.MatchString(t) && !refsVar(t, vars) {
		return false, false
	}
	switch {
	case grepQRe.MatchString(t) && !strings.Contains(t, " -v"):
		return true, neg
	case (strings.Contains(t, "[") || strings.HasPrefix(t, "test ")) && cmpOpRe.MatchString(t):
		return true, neg != strings.Contains(t, "!=")
	}
	return false, false
}

// shellStmt is one statement of a shell step with the branch it is on:
// fail when it runs only for a failed check, pass when only for a passed
// one, and top when it is outside any if or case.
type shellStmt struct {
	Text       string
	Fail, Pass bool
	Top        bool
	Bare       bool // the whole statement, with no || or &&
}

// walkShell splits a shell view into statements and places each on the
// branch of the nearest if or case on the permission value, and on the
// side of a || or && after a permission test.
func walkShell(v string, vars []string) []shellStmt {
	type frame struct {
		perm, deny, isCase bool
		branch             string // "cond", "then", "else", or a case arm
	}
	var stack []frame
	var out []shellStmt
	var stmts []string
	for _, line := range strings.Split(strings.ReplaceAll(v, ";;", "\n;;\n"), "\n") {
		if strings.TrimSpace(line) == ";;" {
			stmts = append(stmts, ";;")
			continue
		}
		for _, s := range strings.Split(line, ";") {
			stmts = append(stmts, strings.TrimSpace(s))
		}
	}
	expectArm := false
	for k := 0; k < len(stmts); k++ {
		s := stmts[k]
		if s == "" {
			continue
		}
		if s == ";;" {
			expectArm = true
			continue
		}
		top := func() *frame {
			if len(stack) == 0 {
				return nil
			}
			return &stack[len(stack)-1]
		}
		switch {
		case s == "fi" || strings.HasPrefix(s, "fi ") || s == "esac" || strings.HasPrefix(s, "esac "):
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			expectArm = false
			continue
		case s == "done" || s == "do" || s == "{" || s == "}":
			continue
		case strings.HasPrefix(s, "if ") || strings.HasPrefix(s, "if !"):
			ok, deny := permTest(s, vars)
			stack = append(stack, frame{perm: ok, deny: deny, branch: "cond"})
			continue
		case strings.HasPrefix(s, "elif "):
			if f := top(); f != nil {
				f.perm, f.deny = permTest(s, vars)
				f.branch = "cond"
			}
			continue
		case strings.HasPrefix(s, "case "):
			m := caseHeadRe.FindStringSubmatch(s)
			if m == nil {
				continue
			}
			isPerm := permAPIRe.MatchString(m[1]) || refsVar(m[1], vars)
			stack = append(stack, frame{perm: isPerm, isCase: true})
			expectArm = true
			if strings.TrimSpace(m[3]) != "" {
				stmts = append(stmts[:k+1], append([]string{strings.TrimSpace(m[3])}, stmts[k+1:]...)...)
			}
			continue
		}
		if f := top(); f != nil && f.isCase && expectArm {
			if m := armRe.FindStringSubmatch(s); m != nil {
				f.branch = m[1]
				expectArm = false
				s = strings.TrimSpace(m[2])
				if s == "" {
					continue
				}
			}
		}
		for _, kw := range []string{"then", "else", "do"} {
			if s == kw || strings.HasPrefix(s, kw+" ") {
				if f := top(); f != nil && kw != "do" {
					f.branch = kw
				}
				s = strings.TrimSpace(strings.TrimPrefix(s, kw))
			}
		}
		if s == "" {
			continue
		}
		// Branch from the enclosing block.
		blockFail, blockPass := false, false
		if f := top(); f != nil && f.perm {
			switch {
			case f.isCase && strings.TrimSpace(f.branch) == "*":
				blockFail = true
			case f.isCase && allowRoleRe.MatchString(f.branch) && !denyRoleRe.MatchString(f.branch):
				blockPass = true
			case f.isCase && denyRoleRe.MatchString(f.branch) && !allowRoleRe.MatchString(f.branch):
				blockFail = true
			case f.branch == "then":
				blockFail, blockPass = f.deny, !f.deny
			case f.branch == "else":
				blockFail, blockPass = !f.deny, f.deny
			}
		}
		// Sides of || and && after a permission test.
		ops := opSplitRe.FindAllStringIndex(s, -1)
		if len(ops) == 0 {
			out = append(out, shellStmt{Text: s, Fail: blockFail, Pass: blockPass, Top: len(stack) == 0, Bare: true})
			continue
		}
		first := s[:ops[0][0]]
		ok, deny := permTest(first, vars)
		out = append(out, shellStmt{Text: first, Fail: blockFail, Pass: blockPass, Top: len(stack) == 0})
		for i, op := range ops {
			end := len(s)
			if i+1 < len(ops) {
				end = ops[i+1][0]
			}
			part := s[op[1]:end]
			st := shellStmt{Text: part, Top: len(stack) == 0}
			if ok {
				and := s[op[0]:op[1]] == "&&"
				passSide := and != deny // && after an allow test, || after a deny test
				st.Fail, st.Pass = !passSide, passSide
			} else {
				st.Fail, st.Pass = blockFail, blockPass
				if s[op[0]:op[1]] == "||" && !ok {
					st.Fail, st.Pass = false, false // runs when an unrelated command fails
				}
			}
			out = append(out, st)
		}
	}
	return out
}

// permStops reports whether a shell step that looks up the user's
// permission stops when the check fails. Only these forms count: an exit
// with a non-zero number or a variable on the branch a failed check
// takes (after || on an allow test, after && on a deny test, in the then
// or else of an if on the permission value, or in a case arm for other
// values), with quotes, heredocs and uncalled functions left out; or,
// under GitHub's default bash -e and outside any block, a grep -q or a
// comparison of the permission value run as a statement of its own, with
// no set +e. Anything else is not a stop.
func permStops(run string) bool {
	if !permAPIRe.MatchString(run) {
		return false
	}
	vars := permVars(run)
	v := shellView(run)
	errexit := !setPlusERe.MatchString(v)
	stopFns := stoppingFuncs(v)
	for _, st := range walkShell(v, vars) {
		if st.Fail && (exitStopRe.MatchString(st.Text) || callsAny(st.Text, stopFns)) {
			return true
		}
		if errexit && st.Top && st.Bare {
			if ok, deny := permTest(st.Text, vars); ok && !deny {
				return true
			}
		}
	}
	return false
}

// shellWritesOnPass reports whether a shell step writes name=val to
// GITHUB_OUTPUT, and only on the branch a passed check takes.
func shellWritesOnPass(run, name, val string) bool {
	if !permAPIRe.MatchString(run) {
		return false
	}
	vars := permVars(run)
	w := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `=([^\s>"']*)`)
	found := false
	for _, st := range walkShell(shellViewKeep(run), vars) {
		if !strings.Contains(st.Text, "GITHUB_OUTPUT") {
			continue
		}
		for _, m := range w.FindAllStringSubmatch(st.Text, -1) {
			switch {
			case m[1] == val && st.Pass:
				found = true
			case m[1] == val, strings.Contains(m[1], "$"):
				return false // the value written elsewhere, or from a variable
			}
		}
	}
	return found
}

var (
	jsIfRe       = regexp.MustCompile(`\bif\s*\(`)
	jsStopRe     = regexp.MustCompile(`setFailed\s*\(|process\.exit\s*\(\s*[1-9]|\bthrow\b`)
	jsAssignRe   = regexp.MustCompile(`(?:const|let|var)\s+(\{[^}]*\}|[A-Za-z_$][\w$]*)\s*=\s*([^;\n]*)`)
	jsIdentRe    = regexp.MustCompile(`[A-Za-z_$][\w$]*`)
	jsSetOutRe   = regexp.MustCompile(`setOutput\s*\(\s*['"\x60]([\w-]+)['"\x60]\s*,\s*([^)]*)\)`)
	jsDenyCondRe = regexp.MustCompile(`!\s*[\w$\[(.'"]|!==?`)
)

// jsPermIdents lists names that hold a permission lookup's result, or
// something worked out from it.
func jsPermIdents(c string) map[string]bool {
	ids := map[string]bool{}
	for pass := 0; pass < 3; pass++ {
		for _, m := range jsAssignRe.FindAllStringSubmatch(c, -1) {
			rhs := m[2]
			if !jsPermTerm(rhs, ids) && !scriptPermRe.MatchString(rhs) {
				continue
			}
			for _, id := range jsIdentRe.FindAllString(m[1], -1) {
				ids[id] = true
			}
		}
	}
	return ids
}

func jsPermTerm(x string, ids map[string]bool) bool {
	if strings.Contains(x, "permission") || allowRoleRe.MatchString(x) {
		return true
	}
	for _, id := range jsIdentRe.FindAllString(x, -1) {
		if ids[id] {
			return true
		}
	}
	return false
}

// jsBlocks lists each if in the code with its condition and the span of
// the statement or block it guards.
func jsBlocks(c string) (conds []string, spans [][2]int) {
	for _, loc := range jsIfRe.FindAllStringIndex(c, -1) {
		depth, i := 1, loc[1]
		for ; i < len(c) && depth > 0; i++ {
			switch c[i] {
			case '(':
				depth++
			case ')':
				depth--
			}
		}
		cond := c[loc[1] : i-1]
		j := i
		for j < len(c) && (c[j] == ' ' || c[j] == '\t' || c[j] == '\n') {
			j++
		}
		end := len(c)
		if j < len(c) && c[j] == '{' {
			d := 0
			for k := j; k < len(c); k++ {
				if c[k] == '{' {
					d++
				} else if c[k] == '}' {
					d--
					if d == 0 {
						end = k
						break
					}
				}
			}
		} else if k := strings.IndexAny(c[j:], ";\n"); k >= 0 {
			end = j + k
		}
		conds = append(conds, cond)
		spans = append(spans, [2]int{j, end})
	}
	return
}

// jsBranch says on which branch of a permission test position p sits:
// the innermost if around it decides.
func jsBranch(c string, p int, ids map[string]bool) (fail, pass bool) {
	conds, spans := jsBlocks(c)
	best := -1
	for i, sp := range spans {
		if p >= sp[0] && p < sp[1] && (best < 0 || sp[0] > spans[best][0]) {
			best = i
		}
	}
	if best < 0 || !jsPermTerm(conds[best], ids) {
		return false, false
	}
	deny := jsDenyCondRe.MatchString(conds[best])
	return deny, !deny
}

// jsStops reports whether code stops on a failed permission check:
// setFailed, process.exit with a non-zero status or a throw inside an if
// whose condition tests the permission result and passes when it fails.
func jsStops(code string) bool {
	c := lineCommentRe.ReplaceAllString(blockCommentRe.ReplaceAllString(code, ""), "")
	if !scriptPermRe.MatchString(c) {
		return false
	}
	ids := jsPermIdents(c)
	for _, loc := range jsStopRe.FindAllStringIndex(c, -1) {
		if fail, _ := jsBranch(c, loc[0], ids); fail {
			return true
		}
	}
	return false
}

// jsWritesOnPass reports whether code sets output name to val only when
// the check passed, or to a value worked out from the permission.
func jsWritesOnPass(code, name, val string) bool {
	c := lineCommentRe.ReplaceAllString(blockCommentRe.ReplaceAllString(code, ""), "")
	if !scriptPermRe.MatchString(c) {
		return false
	}
	ids := jsPermIdents(c)
	found := false
	for _, m := range jsSetOutRe.FindAllStringSubmatchIndex(c, -1) {
		if c[m[2]:m[3]] != name {
			continue
		}
		arg := strings.TrimSpace(c[m[4]:m[5]])
		lit := strings.Trim(arg, `'"`+"`")
		switch {
		case lit == val && lit != arg:
			if _, pass := jsBranch(c, m[0], ids); pass {
				found = true
			} else {
				return false
			}
		case lit != arg:
			// another literal value
		case jsPermTerm(arg, ids) && val == "true":
			found = true
		default:
			return false
		}
	}
	return found
}

// stoppingFuncs lists shell functions whose body exits with a status
// that may be non-zero.
func stoppingFuncs(v string) []string {
	var out []string
	for _, m := range funcDefRe.FindAllStringSubmatchIndex(v, -1) {
		depth, end := 0, len(v)
		for i := m[1] - 1; i < len(v); i++ {
			if v[i] == '{' {
				depth++
			} else if v[i] == '}' {
				depth--
				if depth == 0 {
					end = i
					break
				}
			}
		}
		if exitStopRe.MatchString(v[m[1]:end]) {
			out = append(out, v[m[2]:m[3]])
		}
	}
	return out
}

func callsAny(x string, fns []string) bool {
	f := strings.Fields(x)
	if len(f) == 0 {
		return false
	}
	for _, n := range fns {
		if f[0] == n {
			return true
		}
	}
	return false
}
