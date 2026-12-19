package secrets

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/Saivineeth147/tollgate/internal/policy"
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
	Headers     map[string]bool      // canonical header names allowed; nil = any header
}

// Location is a part of a request.
type Location string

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
	redactor *Replacer
}

// NewStore builds a store. Validation happens in the config package.
func NewStore(list []Secret) *Store {
	s := &Store{secrets: list}
	var det, red []Pair
	for _, sec := range list {
		det = append(det, Pair{Name: sec.Name, From: []byte(sec.Placeholder), To: []byte(sec.Placeholder)})
		for _, v := range Variants(sec.Value) {
			red = append(red, Pair{Name: sec.Name, From: v, To: []byte(sec.Placeholder)})
		}
	}
	s.detector = NewReplacer(det)
	s.redactor = NewReplacer(red)
	return s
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
	add(url.QueryEscape(raw))
	add(url.PathEscape(raw))
	if j, err := json.Marshal(raw); err == nil {
		add(strings.Trim(string(j), `"`))
	}
	return out
}

// List returns the secrets (values included; do not log them).
func (s *Store) List() []Secret { return append([]Secret(nil), s.secrets...) }

// Len is the number of secrets.
func (s *Store) Len() int { return len(s.secrets) }

// Names lists secret names.
func (s *Store) Names() []string {
	var n []string
	for _, x := range s.secrets {
		n = append(n, x.Name)
	}
	return n
}

func (sec *Secret) boundTo(agent, host string, port int) bool {
	if len(sec.Agents) > 0 {
		ok := false
		for _, a := range sec.Agents {
			if a == agent {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	for _, h := range sec.Hosts {
		if h.Match(host, port) {
			return true
		}
	}
	return false
}

// Outbound returns the replacer that turns placeholders into real values,
// holding only the secrets this agent may send to this host in this part
// of the request (header names only matter for InHeader).
func (s *Store) Outbound(agent, host string, port int, loc Location, header string) *Replacer {
	var ps []Pair
	for i := range s.secrets {
		sec := &s.secrets[i]
		if sec.boundTo(agent, host, port) && sec.allowedAt(loc, header) {
			ps = append(ps, Pair{Name: sec.Name, From: []byte(sec.Placeholder), To: sec.Value})
		}
	}
	return NewReplacer(ps)
}

// BoundToHost names the secrets this agent may send to this host at all.
func (s *Store) BoundToHost(agent, host string, port int) map[string]bool {
	m := map[string]bool{}
	for i := range s.secrets {
		if s.secrets[i].boundTo(agent, host, port) {
			m[s.secrets[i].Name] = true
		}
	}
	return m
}

// Detector finds every placeholder without changing anything.
func (s *Store) Detector() *Replacer { return s.detector }

// Redactor turns every real value (and its escaped forms) back into its
// placeholder. It is used on everything going back to the agent and on
// everything written to logs.
func (s *Store) Redactor() *Replacer { return s.redactor }

// RedactString is a convenience for log lines and error text.
func (s *Store) RedactString(str string) string {
	if s == nil {
		return str
	}
	return s.redactor.ReplaceString(str, nil)
}
