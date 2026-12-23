// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"fmt"
	"net/url"
	"path"
	"strings"
)

// Action is what happens to a matching request.
type Action int

// Actions a rule can take.
const (
	Deny Action = iota
	Allow
	// Ask means a person must approve. Approvals arrive in a later
	// version; until an approver is plugged in, Ask behaves as Deny.
	Ask
)

func (a Action) String() string {
	switch a {
	case Allow:
		return "allow"
	case Ask:
		return "ask"
	default:
		return "deny"
	}
}

// ParseAction reads "allow", "deny" or "ask".
func ParseAction(s string) (Action, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "allow":
		return Allow, nil
	case "deny":
		return Deny, nil
	case "ask":
		return Ask, nil
	}
	return Deny, fmt.Errorf("unknown action %q (use allow, deny or ask)", s)
}

// Rule is one line of policy. Empty lists match everything.
type Rule struct {
	Name    string
	Hosts   []HostPattern
	Paths   []string // globs: '*' within one segment, '**' any number of segments
	Methods []string // upper case
	Agents  []string
	Action  Action
}

// Policy is an ordered rule list. The first matching rule wins; if none
// matches, Default applies.
type Policy struct {
	Rules   []Rule
	Default Action
}

// Request is what the policy looks at. Host must be normalized and Path
// cleaned (see CleanPath).
type Request struct {
	Agent  string
	Method string
	Host   string
	Port   int
	Path   string
}

// Decision is the result of Decide.
type Decision struct {
	Action Action
	Rule   string // rule name, or "default"
	Index  int    // the rule's position in its list, from 1; 0 for the default
}

func (r *Rule) matchHost(host string, port int) bool {
	if len(r.Hosts) == 0 {
		return true
	}
	for _, h := range r.Hosts {
		if h.Match(host, port) {
			return true
		}
	}
	return false
}

func (r *Rule) matchAgent(agent string) bool {
	if len(r.Agents) == 0 {
		return true
	}
	for _, a := range r.Agents {
		if a == agent {
			return true
		}
	}
	return false
}

func (r *Rule) matchMethod(m string) bool {
	if len(r.Methods) == 0 {
		return true
	}
	for _, x := range r.Methods {
		if x == m {
			return true
		}
	}
	return false
}

// matchPath matches the request path against the rule's globs. Allow rules
// match the path exactly as sent. Deny and ask rules match a loosened form
// (see Loosen), because many servers treat other spellings as the same
// resource: loose matching can only make a decision stricter.
func (r *Rule) matchPath(p, loose string) bool {
	if len(r.Paths) == 0 {
		return true
	}
	for _, g := range r.Paths {
		if r.Action == Allow {
			if MatchPath(g, p) {
				return true
			}
		} else if MatchPath(Loosen(g), loose) {
			return true
		}
	}
	return false
}

// Loosen returns the form of a cleaned path (or path glob) that deny and
// ask rules compare: lower case, each segment cut at its first ';'
// (matrix parameters), and no trailing slash.
func Loosen(p string) string {
	segs := strings.Split(strings.ToLower(p), "/")
	for i, s := range segs {
		if j := strings.IndexByte(s, ';'); j >= 0 {
			segs[i] = s[:j]
		}
	}
	out := strings.Join(segs, "/")
	for len(out) > 1 && strings.HasSuffix(out, "/") {
		out = out[:len(out)-1]
	}
	return out
}

// ValidMethod reports whether m is an upper-case HTTP method token. Methods
// are case sensitive (RFC 9110), but some servers accept "delete" as
// DELETE, so anything else is refused rather than matched against rules
// written in upper case.
func ValidMethod(m string) bool {
	if m == "" || len(m) > 20 {
		return false
	}
	for i := 0; i < len(m); i++ {
		if c := m[i]; c < 'A' || c > 'Z' {
			return false
		}
	}
	return true
}

// Stricter returns the stricter of two decisions: deny before ask before
// allow. On a tie, a is kept.
func Stricter(a, b Decision) Decision {
	rank := map[Action]int{Deny: 2, Ask: 1, Allow: 0}
	if rank[b.Action] > rank[a.Action] {
		return b
	}
	return a
}

// OverrideHeaders are headers many servers and frameworks read as the real
// method of a POST (Google APIs, Rails, Express, Laravel, Spring).
var OverrideHeaders = []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override"}

// Decide applies the policy to one request.
func (p *Policy) Decide(req Request) Decision {
	loose := Loosen(req.Path)
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.matchAgent(req.Agent) && r.matchHost(req.Host, req.Port) && r.matchMethod(req.Method) && r.matchPath(req.Path, loose) {
			return Decision{Action: r.Action, Rule: r.Name, Index: i + 1}
		}
	}
	return Decision{Action: p.Default, Rule: "default"}
}

// Miss is a rule that names a request's host but does not match the request.
type Miss struct {
	Index   int      // the rule's position, from 1
	Because []string // what differs: "agent", "method", "path"
}

// Misses lists the rules before the one that decided (all of them, if the
// default did) that name the request's host and were passed over, using the
// same matching as Decide.
func (p *Policy) Misses(req Request, decided int) []Miss {
	loose := Loosen(req.Path)
	var out []Miss
	for i := range p.Rules {
		if i+1 == decided {
			break
		}
		r := &p.Rules[i]
		if len(r.Hosts) == 0 || !r.matchHost(req.Host, req.Port) {
			continue
		}
		m := Miss{Index: i + 1}
		if !r.matchAgent(req.Agent) {
			m.Because = append(m.Because, "agent")
		}
		if !r.matchMethod(req.Method) {
			m.Because = append(m.Because, "method")
		}
		if !r.matchPath(req.Path, loose) {
			m.Because = append(m.Because, "path")
		}
		out = append(out, m)
	}
	return out
}

// HostReachable reports whether any request to host:port could be allowed
// (or asked). It is used to refuse a tunnel before any TLS is set up.
func (p *Policy) HostReachable(agent, host string, port int) bool {
	for i := range p.Rules {
		r := &p.Rules[i]
		if !r.matchAgent(agent) || !r.matchHost(host, port) {
			continue
		}
		if len(r.Paths) == 0 && len(r.Methods) == 0 {
			return r.Action != Deny
		}
		if r.Action != Deny {
			return true
		}
	}
	return p.Default != Deny
}

// PathFree reports whether the decision for any request from agent to
// host:port is the same whatever its path: no rule that could match the
// agent and host looks at the path. Then a path that is ambiguous to a
// server (an encoded slash, such as npm's /@scope%2fname) cannot change
// what the rules decide.
func (p *Policy) PathFree(agent, host string, port int) bool {
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.matchAgent(agent) && r.matchHost(host, port) && len(r.Paths) > 0 {
			return false
		}
	}
	return true
}

// EncodedSlashOnly reports whether the only thing that makes a path
// ambiguous is an encoded slash (%2F): the path is otherwise clean, with no
// dot segments, empty segments, backslashes, NULs or other encoded
// separators, once or twice decoded.
func EncodedSlashOnly(decoded, raw string) bool {
	lr := strings.ToLower(raw)
	if !strings.Contains(lr, "%2f") {
		return false
	}
	alt := strings.ReplaceAll(lr, "%2f", "_")
	// Decoding the rest must not bring in another separator or dot.
	d, err := url.PathUnescape(alt)
	if err != nil {
		return false
	}
	if _, ok := CleanPath(d, alt); !ok {
		return false
	}
	// Read with the slash decoded, the path must be clean as well: no
	// "a%2f..%2fb" (a dot segment to a server that decodes) and no double
	// encoding ("%252f" decodes to a literal "%2f").
	_, ok := CleanPath(decoded, decoded)
	return ok
}

// ValidatePathGlob checks a path glob.
func ValidatePathGlob(g string) error {
	if !strings.HasPrefix(g, "/") {
		return fmt.Errorf("path %q must start with /", g)
	}
	for _, seg := range strings.Split(g[1:], "/") {
		if seg == "**" {
			continue
		}
		if strings.Contains(seg, "**") {
			return fmt.Errorf("path %q: '**' must be a whole segment", g)
		}
		if _, err := path.Match(seg, ""); err != nil {
			return fmt.Errorf("path %q: %w", g, err)
		}
	}
	return nil
}

// MatchPath matches a cleaned path against a glob.
func MatchPath(glob, p string) bool {
	gs := strings.Split(strings.TrimPrefix(glob, "/"), "/")
	ps := strings.Split(strings.TrimPrefix(p, "/"), "/")
	return matchSegs(gs, ps)
}

func matchSegs(gs, ps []string) bool {
	for len(gs) > 0 {
		if gs[0] == "**" {
			rest := gs[1:]
			for i := 0; i <= len(ps); i++ {
				if matchSegs(rest, ps[i:]) {
					return true
				}
			}
			return false
		}
		if len(ps) == 0 {
			return false
		}
		ok, err := path.Match(gs[0], ps[0])
		if err != nil || !ok {
			return false
		}
		gs, ps = gs[1:], ps[1:]
	}
	return len(ps) == 0
}

// CleanPath returns the path the policy should see. ok is false when the
// path could mean different things to KryptCode and to the server: dot
// segments (also with path parameters, such as "..;x"), segments that are
// only parameters (";x"), doubled slashes, or encoded (or double-encoded)
// slashes, backslashes or dots.
// Such requests are refused rather than guessed at.
func CleanPath(decoded, raw string) (string, bool) {
	if decoded == "" {
		decoded = "/"
	}
	if !strings.HasPrefix(decoded, "/") {
		return "", false
	}
	// Encoded separators and dots in the raw path, and the same after one
	// decode (double encoding such as %252e), can mean a different path to
	// a server that decodes again.
	lr, ld := strings.ToLower(raw), strings.ToLower(decoded)
	for _, bad := range []string{"%2f", "%5c", "%2e", "%00"} {
		if strings.Contains(lr, bad) || strings.Contains(ld, bad) {
			return "", false
		}
	}
	if strings.ContainsAny(decoded, "\\\x00") {
		return "", false
	}
	// Servers that take ';' as the start of path parameters (Tomcat,
	// Spring, Jetty) read "..;x" as "..", and ";x" as an empty segment,
	// so the same path would name another resource there.
	for _, seg := range strings.Split(decoded, "/") {
		if i := strings.IndexByte(seg, ';'); i >= 0 {
			if head := seg[:i]; head == "" || head == "." || head == ".." {
				return "", false
			}
		}
	}
	c := path.Clean(decoded)
	if strings.HasSuffix(decoded, "/") && c != "/" {
		c += "/"
	}
	if c != decoded {
		return "", false
	}
	return c, true
}
