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

// splitOr splits an expression at top level "||".
func splitOr(expr string) []string {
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
		case c == '|' && depth == 0 && i+1 < len(expr) && expr[i+1] == '|':
			out = append(out, expr[start:i])
			start = i + 2
			i++
		}
	}
	return append(out, expr[start:])
}

var (
	assocEqRe        = regexp.MustCompile(`(?i)author_association\s*==\s*'(OWNER|MEMBER|COLLABORATOR)'|'(OWNER|MEMBER|COLLABORATOR)'\s*==\s*[\w.]*author_association`)
	assocListRe      = regexp.MustCompile(`(?i)contains\(\s*fromjson\(\s*'(\[[^\]]*\])'\s*\)\s*,\s*[\w.]*author_association\s*\)`)
	actorEqRe        = regexp.MustCompile(`(?i)(github\.(actor|triggering_actor)|github\.event\.(sender|comment\.user|issue\.user|review\.user)\.login)\s*==\s*'([^']+)'|'([^']+)'\s*==\s*(github\.(actor|triggering_actor)|github\.event\.sender\.login)`)
	actorListRe      = regexp.MustCompile(`(?i)contains\(\s*fromjson\(\s*'(\[[^\]]*\])'\s*\)\s*,\s*(github\.(actor|triggering_actor)|github\.event\.(sender|comment\.user)\.login)\s*\)`)
	forkCheckRe      = regexp.MustCompile(`(?i)head\.repo\.full_name\s*==\s*github\.repository|github\.repository\s*==\s*[\w.]*head\.repo\.full_name|head\.repo\.fork\s*==\s*false|!\s*github\.event\.pull_request\.head\.repo\.fork`)
	eventNameRe      = regexp.MustCompile(`(?i)github\.event_name\s*==\s*'([a-z_]+)'`)
	labelGateRe      = regexp.MustCompile(`(?i)github\.event\.label\.name\s*==|==\s*github\.event\.label\.name`)
	ownerGateRe      = regexp.MustCompile(`(?i)github\.actor\s*==\s*github\.repository_owner|github\.repository_owner\s*==\s*github\.actor`)
	stepOutputGateRe = regexp.MustCompile(`steps\.([\w-]+)\.outputs`)
)

// gateIn reports whether an if: condition only lets trusted users through.
// Every "||" branch must hold a check; a branch with none lets anyone in.
// gateSteps are ids of earlier steps that check the user's permission.
func gateIn(cond string, gateSteps map[string]bool) (bool, string) {
	c := strings.TrimSpace(cond)
	if c == "" {
		return false, ""
	}
	c = strings.TrimSuffix(strings.TrimPrefix(c, "${{"), "}}")
	lc := strings.ToLower(c)
	why := ""
	for _, d := range splitOr(lc) {
		ok, w := gateTerm(d, gateSteps)
		if !ok {
			return false, ""
		}
		if why == "" {
			why = w
		}
	}
	return true, why
}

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
