// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Saivineeth147/kryptcode/internal/policy"
)

// Secret is one real credential and the placeholder agents use instead.
type Secret struct {
	Name        string
	Placeholder string
	Value       []byte
	Hosts       []policy.HostPattern // where the real value may be sent
	Agents      []string             // which agents may use it; empty = all
	FromEnv     string               // variable the real value was read from
	ExportAs    []string             // variables that carry the placeholder to agents
	In          map[Location]bool    // where in a request the swap may happen
	Dynamic     bool                 // value is attached later by a broker; the placeholder is left in place
	Headers     map[string]bool      // canonical header names allowed; nil = any header
	Paths       []string             // path globs the real value may be sent to; empty = any path
}

// Location is a part of a request.
type Location string

// Parts of a request a secret may be placed in.
const (
	InHeader Location = "header"
	InQuery  Location = "query"
	InPath   Location = "path"
	InBody   Location = "body"
)

// DefaultHeaders are the headers a secret may be placed in when the config
// does not say. Swapping only into auth headers stops an agent from
// writing a real secret into stored content (a gist, an issue, a file) on a
// host the secret is allowed to reach.
var DefaultHeaders = []string{"Authorization", "X-Api-Key", "Api-Key", "X-Auth-Token", "Private-Token", "X-Goog-Api-Key", "Ocp-Apim-Subscription-Key"}

func (sec *Secret) allowedAt(loc Location, header string) bool {
	if !sec.In[loc] {
		return false
	}
	if loc == InHeader && sec.Headers != nil && !sec.Headers[http.CanonicalHeaderKey(header)] {
		return false
	}
	return true
}

// Store holds all secrets and builds replacers from them.
type Store struct {
	secrets  []Secret
	detector *Replacer
	static   []Pair

	mu       sync.Mutex
	extra    map[string]Pair // value -> pair, for tokens a broker has seen
	redactor atomic.Pointer[Replacer]
}

// NewStore builds a store. Validation happens in the config package.
func NewStore(list []Secret) *Store {
	s := &Store{secrets: list, extra: map[string]Pair{}}
	var det []Pair
	for _, sec := range list {
		det = append(det, Pair{Name: sec.Name, From: []byte(sec.Placeholder), To: []byte(sec.Placeholder)})
		for _, v := range Variants(sec.Value) {
			s.static = append(s.static, Pair{Name: sec.Name, From: v, To: []byte(sec.Placeholder)})
		}
	}
	s.detector = NewReplacer(det)
	s.redactor.Store(NewReplacer(s.static))
	return s
}

// AddRedaction makes value (and its escaped forms) count as a secret from
// now on: it is scrubbed from responses and logs and shown as placeholder.
// Brokers call it for every token they obtain. Values shorter than 8
// bytes are ignored.
func (s *Store) AddRedaction(name, value, placeholder string) {
	if len(value) < 8 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for _, v := range Variants([]byte(value)) {
		if _, ok := s.extra[string(v)]; !ok {
			s.extra[string(v)] = Pair{Name: name, From: v, To: []byte(placeholder)}
			changed = true
		}
	}
	if !changed {
		return
	}
	all := append([]Pair(nil), s.static...)
	for _, p := range s.extra {
		all = append(all, p)
	}
	s.redactor.Store(NewReplacer(all))
}

// Variants are the forms a secret can take when a server echoes it back:
// as is, URL-escaped and JSON-escaped.
func Variants(v []byte) [][]byte {
	seen := map[string]bool{}
	var out [][]byte
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, []byte(s))
		}
	}
	raw := string(v)
	add(raw)
	for _, u := range []string{url.QueryEscape(raw), url.PathEscape(raw)} {
		add(u)
		add(lowerPercent(u)) // some encoders write %2f, not %2F
	}
	// JSON: with and without HTML escaping of <, > and &, each also with
	// '/' written as '\/' (PHP, some Java writers), and with every ASCII
	// punctuation character written as a \u00XX escape.
	for _, j := range jsonForms(raw) {
		add(j)
		add(strings.ReplaceAll(j, "/", `\/`))
	}
	add(uEscapePunct(raw, false))
	add(uEscapePunct(raw, true))
	// Other percent-encoders: every byte (upper and lower case hex), all
	// but unreserved characters and '/' (Python's quote), and JavaScript's
	// encodeURI.
	for _, lower := range []bool{false, true} {
		add(percentAll(v, "", lower, true))
		add(percentAll(v, "-._~/", lower, false))
		add(percentAll(v, "-._~!*'();,/?:@&=+$#", lower, false))
		add(percentAll(v, "-._~!*'()", lower, false)) // encodeURIComponent
	}
	// HTML entities, as in an error page that reflects its input: Go's
	// html.EscapeString and Python's html.escape.
	add(html.EscapeString(raw))
	add(strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#x27;").Replace(raw))
	add(hex.EncodeToString(v))
	add(strings.ToUpper(hex.EncodeToString(v)))
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		for _, b := range base64Cores(v, enc) {
			add(b)
			add(url.QueryEscape(b))
			add(strings.ReplaceAll(b, "/", `\/`)) // JSON writers that escape '/'
		}
	}
	return out
}

// jsonForms returns the secret as the inside of a JSON string, with and
// without HTML escaping.
func jsonForms(raw string) []string {
	var out []string
	if j, err := json.Marshal(raw); err == nil {
		out = append(out, strings.Trim(string(j), `"`))
	}
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if enc.Encode(raw) == nil {
		out = append(out, strings.Trim(strings.TrimSpace(b.String()), `"`))
	}
	return out
}

// percentAll percent-encodes the bytes of v: with every set, all of them;
// otherwise all but ASCII letters, digits and the characters in keep.
func percentAll(v []byte, keep string, lower, every bool) string {
	digits := "0123456789ABCDEF"
	if lower {
		digits = "0123456789abcdef"
	}
	var b strings.Builder
	for _, c := range v {
		if !every && c < 0x80 && (c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(keep, c) >= 0) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(digits[c>>4])
		b.WriteByte(digits[c&15])
	}
	return b.String()
}

// lowerPercent writes the hex digits of %XX escapes in lower case.
func lowerPercent(s string) string {
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' {
			for _, k := range []int{i + 1, i + 2} {
				if b[k] >= 'A' && b[k] <= 'F' {
					b[k] += 'a' - 'A'
				}
			}
			i += 2
		}
	}
	return string(b)
}

// uEscapePunct writes every ASCII punctuation character of s as a JSON
// \u00XX escape (upper-case hex digits if upper), and escapes '"' and '\'
// that way too. It returns "" when s has no punctuation.
func uEscapePunct(s string, upper bool) string {
	var b strings.Builder
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x80 && (c >= 0x21 && c <= 0x2f || c >= 0x3a && c <= 0x40 || c >= 0x5b && c <= 0x60 || c >= 0x7b && c <= 0x7e) {
			f := `\u%04x`
			if upper {
				f = `\u%04X`
			}
			fmt.Fprintf(&b, f, c)
			n++
			continue
		}
		b.WriteByte(c)
	}
	if n == 0 {
		return ""
	}
	return b.String()
}

// base64Cores returns, for each of the three byte offsets the secret can
// have inside a longer base64 text, the characters that depend on the
// secret's bytes alone. Such a run appears wherever the secret is encoded,
// whatever surrounds it, with or without padding.
func base64Cores(v []byte, enc *base64.Encoding) []string {
	var out []string
	for k := 0; k < 3; k++ {
		s := enc.EncodeToString(append(make([]byte, k), v...))
		first := (8*k + 5) / 6       // first character with no prefix bits
		last := 8 * (k + len(v)) / 6 // characters before this one hold secret bits only
		if last-first >= 8 {
			out = append(out, s[first:last])
		}
	}
	return out
}

// List returns the secrets (values included; do not log them).
func (s *Store) List() []Secret { return append([]Secret(nil), s.secrets...) }

// Len is the number of secrets.
func (s *Store) Len() int { return len(s.secrets) }

// IsDynamic reports a secret whose value a broker attaches.
func (s *Store) IsDynamic(name string) bool {
	return slices.ContainsFunc(s.secrets, func(x Secret) bool { return x.Name == name && x.Dynamic })
}

// Names lists secret names.
func (s *Store) Names() []string {
	var n []string
	for _, x := range s.secrets {
		n = append(n, x.Name)
	}
	return n
}

// atPath reports whether the secret may be sent to this request path. The
// path is matched exactly as sent, as allow rules are, so another spelling
// of a listed path gets no secret.
func (sec *Secret) atPath(p string) bool {
	if len(sec.Paths) == 0 {
		return true
	}
	for _, g := range sec.Paths {
		if policy.MatchPath(g, p) {
			return true
		}
	}
	return false
}

func (sec *Secret) boundTo(agent, host string, port int) bool {
	return sec.forAgent(agent) && sec.forHost(host, port)
}

func (sec *Secret) forAgent(agent string) bool {
	return len(sec.Agents) == 0 || slices.Contains(sec.Agents, agent)
}

func (sec *Secret) forHost(host string, port int) bool {
	for _, h := range sec.Hosts {
		if h.Match(host, port) {
			return true
		}
	}
	return false
}

// Outbound returns the replacer that turns placeholders into real values,
// holding only the secrets this agent may send to this host and path in
// this part of the request (header names only matter for InHeader).
func (s *Store) Outbound(agent, host string, port int, path string, loc Location, header string) *Replacer {
	var ps []Pair
	for i := range s.secrets {
		sec := &s.secrets[i]
		if sec.boundTo(agent, host, port) && sec.atPath(path) && sec.allowedAt(loc, header) {
			to := sec.Value
			if sec.Dynamic {
				to = []byte(sec.Placeholder) // left for the broker
			}
			ps = append(ps, Pair{Name: sec.Name, From: []byte(sec.Placeholder), To: to})
		}
	}
	return NewReplacer(ps)
}

// BoundToHost names the secrets this agent may send to this host and path
// at all.
func (s *Store) BoundToHost(agent, host string, port int, path string) map[string]bool {
	m := map[string]bool{}
	for i := range s.secrets {
		if s.secrets[i].boundTo(agent, host, port) && s.secrets[i].atPath(path) {
			m[s.secrets[i].Name] = true
		}
	}
	return m
}

// Use says where in a request to one host and path a secret's placeholder
// is swapped, or why it is not.
type Use struct {
	Name        string
	Placeholder string
	OAuth       bool
	In          []Location // empty: not swapped
	Headers     []string   // for InHeader, sorted; empty = any header
	Not         []string   // what rules it out: "agent", "host", "path"
}

// Uses reports on every secret, by asking Outbound what it would swap.
func (s *Store) Uses(agent, host string, port int, path string) []Use {
	swaps := func(name string, loc Location, header string) bool {
		for _, p := range s.Outbound(agent, host, port, path, loc, header).Pairs() {
			if p.Name == name {
				return true
			}
		}
		return false
	}
	out := make([]Use, 0, len(s.secrets))
	for i := range s.secrets {
		sec := &s.secrets[i]
		u := Use{Name: sec.Name, Placeholder: sec.Placeholder, OAuth: sec.Dynamic}
		headers := slices.Sorted(maps.Keys(sec.Headers))
		if sec.Headers == nil {
			headers = []string{"X-Any"} // any header will do
		}
		for _, h := range headers {
			if swaps(sec.Name, InHeader, h) {
				if len(u.In) == 0 {
					u.In = append(u.In, InHeader)
				}
				if sec.Headers != nil {
					u.Headers = append(u.Headers, h)
				}
			}
		}
		for _, loc := range []Location{InQuery, InPath, InBody} {
			if swaps(sec.Name, loc, "") {
				u.In = append(u.In, loc)
			}
		}
		if !sec.forAgent(agent) {
			u.Not = append(u.Not, "agent")
		}
		if !sec.forHost(host, port) {
			u.Not = append(u.Not, "host")
		} else if !sec.atPath(path) {
			u.Not = append(u.Not, "path")
		}
		out = append(out, u)
	}
	return out
}

// PathScoped reports whether a secret this agent may send to this host is
// limited to some paths, so that the path of a request matters to it.
func (s *Store) PathScoped(agent, host string, port int) bool {
	for i := range s.secrets {
		if len(s.secrets[i].Paths) > 0 && s.secrets[i].boundTo(agent, host, port) {
			return true
		}
	}
	return false
}

// Detector finds every placeholder without changing anything.
func (s *Store) Detector() *Replacer { return s.detector }

// Redactor turns every real value (and its escaped forms) back into its
// placeholder. It is used on everything going back to the agent and on
// everything written to logs.
func (s *Store) Redactor() *Replacer { return s.redactor.Load() }

// RedactString is a convenience for log lines and error text.
func (s *Store) RedactString(str string) string {
	if s == nil {
		return str
	}
	return s.redactor.Load().ReplaceString(str, nil)
}
