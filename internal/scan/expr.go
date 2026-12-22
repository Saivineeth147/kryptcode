// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"regexp"
	"sort"
	"strings"
)

var (
	secretRefRe   = regexp.MustCompile(`secrets\s*\.\s*([A-Za-z_][A-Za-z0-9_-]*)|secrets\s*\[\s*'([^']+)'\s*\]`)
	secretIndexRe = regexp.MustCompile(`secrets\s*\[\s*[^'\s]`) // secrets[matrix.x] and the like
	allSecretsRe  = regexp.MustCompile(`(?i)tojson\(\s*secrets\s*\)`)
	tokenRefRe    = regexp.MustCompile(`github\s*\.\s*token\b|secrets\s*\.\s*GITHUB_TOKEN\b`)
	exprRe        = regexp.MustCompile(`\$\{\{([^}]|\}[^}])*\}\}`)
	// taintedRe matches event fields whose text an outside user can write.
	taintedRe = regexp.MustCompile(`github\s*\.\s*event\s*\.\s*(issue|pull_request|comment|review|review_comment|discussion|head_commit|commits|pages|workflow_run|release)\b[\w.\[\]*'"]*\.(title|body|message|ref|label|head_branch|display_title|name|email|page_name|text)\b|github\s*\.\s*head_ref\b|tojson\(\s*github\s*\.\s*event\s*\)|github\s*\.\s*event\s*\.\s*(issue|pull_request|comment|discussion)\s*\}\}`)
	envRefRe  = regexp.MustCompile(`env\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)`)
)

// secretNames returns the repository secrets a text refers to. all is true
// if it refers to every secret (toJSON(secrets) or a computed name).
func secretNames(s string) (names []string, all bool) {
	for _, e := range exprRe.FindAllString(s, -1) {
		if allSecretsRe.MatchString(e) || secretIndexRe.MatchString(e) {
			all = true
		}
		for _, m := range secretRefRe.FindAllStringSubmatch(e, -1) {
			n := m[1]
			if n == "" {
				n = m[2]
			}
			if !strings.EqualFold(n, "GITHUB_TOKEN") {
				names = append(names, n)
			}
		}
	}
	return names, all
}

func refsToken(s string) bool {
	for _, e := range exprRe.FindAllString(s, -1) {
		if tokenRefRe.MatchString(e) {
			return true
		}
	}
	return false
}

// tainted returns the outsider-written expressions in s.
func tainted(s string) []string {
	var out []string
	for _, e := range exprRe.FindAllString(s, -1) {
		if taintedRe.MatchString(strings.ToLower(e)) || taintedRe.MatchString(e) {
			out = append(out, strings.Join(strings.Fields(e), " "))
		}
	}
	return out
}

func uniq(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// splitTop splits an expression at top-level op ("||" or "&&"), outside
// parentheses and quoted strings.
func splitTop(expr, op string) []string {
	var out []string
	depth, start := 0, 0
	inStr := false
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		switch {
		case c == '\'':
			inStr = !inStr
		case inStr:
		case c == '(':
			depth++
		case c == ')':
			depth--
		case depth == 0 && strings.HasPrefix(expr[i:], op):
			out = append(out, expr[start:i])
			start = i + len(op)
			i += len(op) - 1
		}
	}
	return append(out, expr[start:])
}

// stripParens removes parentheses that wrap the whole expression.
func stripParens(e string) string {
	for {
		e = strings.TrimSpace(e)
		if len(e) < 2 || e[0] != '(' || e[len(e)-1] != ')' {
			return e
		}
		depth, inStr := 0, false
		for i := 0; i < len(e); i++ {
			switch c := e[i]; {
			case c == '\'':
				inStr = !inStr
			case inStr:
			case c == '(':
				depth++
			case c == ')':
				depth--
				if depth == 0 && i != len(e)-1 {
					return e // "(a) && (b)": the first ")" closes early
				}
			}
		}
		e = e[1 : len(e)-1]
	}
}

// gateKind is what an if: condition does for one event.
type gateKind int

const (
	gateOpen  gateKind = iota // an outsider may get through
	gateShut                  // only trusted users get through
	gateNever                 // the condition is false for this event
)

var (
	eventEqRe = regexp.MustCompile(`(?i)^github\.event_name\s*==\s*'([a-z_]+)'$|^'([a-z_]+)'\s*==\s*github\.event_name$`)
	eventNeRe = regexp.MustCompile(`(?i)^github\.event_name\s*!=\s*'([a-z_]+)'$|^'([a-z_]+)'\s*!=\s*github\.event_name$`)
)

// evalGate judges an if: condition for one event ("" when unknown): an
// "||" is shut only if every branch that can be true is shut, an "&&" is
// shut if any part is shut, and a github.event_name test is decided for
// the event, so each trigger is judged on the branches that apply to it.
func evalGate(cond string, gateSteps map[string]bool, event string) (gateKind, string) {
	return evalGateRepo(cond, gateSteps, event, "")
}

// evalGateRepo is evalGate for a repository whose owner/name is known
// ("" when not), so a github.repository test can be decided.
func evalGateRepo(cond string, gateSteps map[string]bool, event, repo string) (gateKind, string) {
	c := strings.TrimSpace(cond)
	if c == "" {
		return gateOpen, ""
	}
	c = strings.TrimSuffix(strings.TrimPrefix(c, "${{"), "}}")
	return evalExpr(strings.ToLower(c), gateSteps, strings.ToLower(event), strings.ToLower(repo), 0)
}

func evalExpr(e string, gateSteps map[string]bool, event, repo string, depth int) (gateKind, string) {
	e = stripParens(e)
	if depth > 20 {
		return gateOpen, ""
	}
	if ors := splitTop(e, "||"); len(ors) > 1 {
		why, live := "", 0
		for _, o := range ors {
			k, w := evalExpr(o, gateSteps, event, repo, depth+1)
			switch k {
			case gateNever:
				continue
			case gateOpen:
				return gateOpen, ""
			}
			live++
			if why == "" {
				why = w
			}
		}
		if live == 0 {
			return gateNever, "does not run on " + event
		}
		return gateShut, why
	}
	if ands := splitTop(e, "&&"); len(ands) > 1 {
		shut, why := false, ""
		for _, a := range ands {
			k, w := evalExpr(a, gateSteps, event, repo, depth+1)
			if k == gateNever {
				return gateNever, "does not run on " + event
			}
			if k == gateShut && !shut {
				shut, why = true, w
			}
		}
		if shut {
			return gateShut, why
		}
		return gateOpen, ""
	}
	if event != "" {
		if m := eventEqRe.FindStringSubmatch(e); m != nil {
			if m[1]+m[2] != event {
				return gateNever, "does not run on " + event
			}
			return gateOpen, ""
		}
		if m := eventNeRe.FindStringSubmatch(e); m != nil {
			if m[1]+m[2] == event {
				return gateNever, "does not run on " + event
			}
			return gateOpen, ""
		}
	}
	if m := repoEqRe.FindStringSubmatch(e); m != nil && repo != "" {
		want := m[1] + m[2]
		if strings.Contains(want, "/") && want != repo || !strings.Contains(want, "/") && !strings.HasPrefix(repo, want+"/") {
			return gateNever, "runs only in " + want
		}
		return gateOpen, ""
	}
	if !actorFields(e, event) {
		return gateOpen, "" // it checks who opened the issue or PR, not who acted
	}
	if ok, w := gateTerm(e, gateSteps); ok && !strings.HasPrefix(e, "!(") {
		return gateShut, w // "!(check)" lets everyone else in
	}
	return gateOpen, ""
}

// gateIn reports whether an if: condition only lets trusted users through,
// whatever the event. gateSteps are ids of earlier steps that check the
// user's permission.
func gateIn(cond string, gateSteps map[string]bool) (bool, string) {
	k, why := evalGate(cond, gateSteps, "")
	return k != gateOpen, why
}

// gateFor is gateIn for one event; a condition that is false for the
// event also keeps outsiders out.
func gateFor(cond string, gateSteps map[string]bool, event string) (bool, string) {
	k, why := evalGate(cond, gateSteps, event)
	return k != gateOpen, why
}

var (
	assocEqRe = regexp.MustCompile(`(?i)author_association\s*==\s*'(OWNER|MEMBER|COLLABORATOR)'|'(OWNER|MEMBER|COLLABORATOR)'\s*==\s*[\w.]*author_association`)
	// The second argument may be one author_association field or several
	// joined with ||, as in contains(list, comment.author_association ||
	// review.author_association): whichever is set must be in the list.
	assocListRe      = regexp.MustCompile(`(?i)contains\(\s*fromjson\(\s*'(\[[^\]]*\])'\s*\)\s*,\s*[\w.]*author_association(\s*\|\|\s*[\w.]*author_association)*\s*\)`)
	actorEqRe        = regexp.MustCompile(`(?i)(github\.(actor|triggering_actor)|github\.event\.(sender|comment\.user|issue\.user|review\.user)\.login)\s*==\s*'([^']+)'|'([^']+)'\s*==\s*(github\.(actor|triggering_actor)|github\.event\.sender\.login)`)
	actorListRe      = regexp.MustCompile(`(?i)contains\(\s*fromjson\(\s*'(\[[^\]]*\])'\s*\)\s*,\s*(github\.(actor|triggering_actor)|github\.event\.(sender|comment\.user)\.login)\s*\)`)
	forkCheckRe      = regexp.MustCompile(`(?i)head_?\.?repo(sitory)?\.full_name\s*==\s*github\.repository|github\.repository\s*==\s*[\w.]*head_?\.?repo(sitory)?\.full_name|head\.repo\.fork\s*==\s*false|head_repository\.fork\s*==\s*false|!\s*github\.event\.(pull_request\.head\.repo|workflow_run\.head_repository)\.fork`)
	eventNameRe      = regexp.MustCompile(`(?i)github\.event_name\s*==\s*'([a-z_]+)'`)
	labelGateRe      = regexp.MustCompile(`(?i)github\.event\.label\.name\s*==|==\s*github\.event\.label\.name`)
	ownerGateRe      = regexp.MustCompile(`(?i)github\.actor\s*==\s*github\.repository_owner|github\.repository_owner\s*==\s*github\.actor`)
	stepOutputGateRe = regexp.MustCompile(`steps\.([\w-]+)\.outputs`)
	// repoEqRe is a test that the run is in one repository or owner,
	// which copied workflows keep from where they came from.
	repoEqRe = regexp.MustCompile(`^github\.(?:repository|repository_owner)\s*==\s*'([^']+)'$|^'([^']+)'\s*==\s*github\.(?:repository|repository_owner)$`)
	// runEventRe is a test on the event of the run a workflow_run follows.
	runEventRe = regexp.MustCompile(`(?i)github\.event\.workflow_run\.event\s*==\s*'([a-z_]+)'|'([a-z_]+)'\s*==\s*github\.event\.workflow_run\.event`)
	mergedRe   = regexp.MustCompile(`(?i)pull_request\.merged\s*(==\s*true)?\s*$|pull_request\.merged\s*==\s*true`)
	// userIDRe is a check on one user by numeric id or login.
	userIDRe = regexp.MustCompile(`(?i)^github\.event\.(?:pull_request\.user|issue\.user|comment\.user|review\.user|sender)\.(?:id|login)\s*==\s*('[^']+'|[0-9]+)$|^('[^']+'|[0-9]+)\s*==\s*github\.event\.(?:pull_request\.user|issue\.user|comment\.user|review\.user|sender)\.(?:id|login)$`)
	// ownerSideRe compares a user field with the repository's owner.
	ownerSideRe  = regexp.MustCompile(`(?i)^github\.event\.(?:pull_request\.user|issue\.user|comment\.user|review\.user|sender)\.(login|id)\s*==\s*github\.repository_owner(_id)?$|^github\.repository_owner(_id)?\s*==\s*github\.event\.(?:pull_request\.user|issue\.user|comment\.user|review\.user|sender)\.(login|id)$`)
	userIDListRe = regexp.MustCompile(`(?i)contains\(\s*fromjson\(\s*'(\[[^\]]*\])'\s*\)\s*,\s*github\.event\.(?:pull_request\.user|issue\.user|comment\.user|review\.user|sender)\.(?:id|login)\s*\)`)
)

func gateTerm(d string, gateSteps map[string]bool) (bool, string) {
	if assocEqRe.MatchString(d) {
		return true, "author association check"
	}
	if m := assocListRe.FindStringSubmatch(d); m != nil {
		l := strings.ToUpper(m[1])
		if !strings.Contains(l, "NONE") && !strings.Contains(l, "CONTRIBUTOR") && !strings.Contains(l, "FIRST_TIME") && !strings.Contains(l, "MANNEQUIN") {
			return true, "author association check"
		}
	}
	if m := actorEqRe.FindStringSubmatch(d); m != nil {
		name := m[4] + m[5]
		if !strings.HasSuffix(name, "[bot]") {
			return true, "check on who triggered it"
		}
	}
	if m := actorListRe.FindStringSubmatch(d); len(m) > 1 && !strings.Contains(m[1], "[bot]") {
		return true, "check on who triggered it"
	}
	if ownerGateRe.MatchString(d) {
		return true, "check on who triggered it"
	}
	if ownerSideRe.MatchString(d) {
		return true, "check that the repository owner triggered it"
	}
	if m := userIDRe.FindStringSubmatch(d); m != nil && !strings.HasSuffix(m[1]+m[2], "[bot]") {
		return true, "check on who opened it"
	}
	if m := userIDListRe.FindStringSubmatch(d); m != nil && !strings.Contains(m[1], "[bot]") {
		return true, "check on who opened it"
	}
	if m := runEventRe.FindStringSubmatch(d); m != nil && !strings.Contains(d, "!=") {
		if ev := m[1] + m[2]; classify(trigger{Event: ev}) == startTrusted && ev != "pull_request" {
			return true, "runs only after a " + ev + " run"
		}
	}
	if mergedRe.MatchString(d) && !strings.Contains(d, "!") && !strings.Contains(d, "false") {
		return true, "runs only on merged pull requests, and merging needs write access"
	}
	// "github.event_name == 'push'" only lets trusted events through.
	if m := eventNameRe.FindStringSubmatch(d); len(m) > 1 && classify(trigger{Event: m[1]}) == startTrusted && !strings.Contains(d, "!=") {
		return true, "runs only on " + m[1]
	}
	if forkCheckRe.MatchString(d) {
		return true, "skips pull requests from forks"
	}
	if labelGateRe.MatchString(d) {
		return true, "needs a label, which only triagers can add"
	}
	for _, m := range stepOutputGateRe.FindAllStringSubmatch(d, -1) {
		if gateSteps[m[1]] {
			return true, "permission check in step " + m[1]
		}
	}
	return false, ""
}

// eventFieldRe finds the event objects a condition reads a person from.
var eventFieldRe = regexp.MustCompile(`(?i)github\.event\.(issue|pull_request|comment|review|discussion)\.(user|author_association)`)

// presentObjects are the objects each event's payload carries, and
// actingObject the one whose user is the person who acted.
var presentObjects = map[string][]string{
	"issues":                      {"issue"},
	"issue_comment":               {"comment", "issue"},
	"pull_request":                {"pull_request"},
	"pull_request_target":         {"pull_request"},
	"pull_request_review":         {"review", "pull_request"},
	"pull_request_review_comment": {"comment", "pull_request"},
	"discussion":                  {"discussion"},
	"discussion_comment":          {"comment", "discussion"},
}

var actingObject = map[string]string{
	"issues": "issue", "pull_request": "pull_request", "pull_request_target": "pull_request",
	"issue_comment": "comment", "pull_request_review": "review", "pull_request_review_comment": "comment",
	"discussion": "discussion", "discussion_comment": "comment",
}

// actorFields reports whether every person a term reads from the event
// payload is the one who acted on this event. The issue's or pull
// request's user and author_association name who opened it: on issues
// and pull request events that is who acted (opened, synchronize), or a
// writer who edited, reopened or labeled it, which is no outsider. On
// comment and review events it is someone else, so a check on it lets
// any commenter through. In "a || b" the first field the event carries
// is the one read. With no event known, only comment, review, sender and
// actor checks count.
func actorFields(term, event string) bool {
	ms := eventFieldRe.FindAllStringSubmatch(term, -1)
	if len(ms) == 0 {
		return true
	}
	if event == "" {
		for _, m := range ms {
			o := strings.ToLower(m[1])
			if o != "comment" && o != "review" {
				return false
			}
		}
		return true
	}
	present := map[string]bool{}
	for _, o := range presentObjects[event] {
		present[o] = true
	}
	acting, known := actingObject[event]
	for _, alt := range splitTop(term, "||") {
		fs := eventFieldRe.FindAllStringSubmatch(alt, -1)
		// The field this alternative reads for the event: the first one
		// the event carries.
		for _, f := range fs {
			o := strings.ToLower(f[1])
			if !present[o] {
				continue
			}
			if !known || o != acting {
				return false
			}
			break
		}
	}
	return true
}
