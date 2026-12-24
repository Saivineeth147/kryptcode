// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/audit"
	"github.com/Saivineeth147/kryptcode/internal/config"
	"github.com/Saivineeth147/kryptcode/internal/secrets"
)

// explainConfig has every kind of rule, and mostly repeated rule names, so
// that a wrong position shows.
const explainConfig = `
listen: 127.0.0.1:0
require_agent_auth: true
max_buffered_body_mb: 1
UNBOUND
agents:
  - name: claude-code
    token_env: TG_TOKEN
  - name: codex
    token_env: TG_TOKEN
secrets:
  - name: github
    from_env: GH
    hosts: [api.example.test]
  - name: other
    from_env: OTHER
    hosts: [other.example.test, "api.example.test:8443"]
    agents: [claude-code]
    in: [query, path, body]
  - name: strict
    from_env: STRICT
    hosts: [api.example.test, "*.example.test"]
    headers: ["*"]
    in: [header, body]
    paths: ["/v1/**"]
rules:
  - name: same
    hosts: [api.example.test]
    paths: ["/admin/**"]
    action: deny
  - name: same
    hosts: [api.example.test]
    methods: [DELETE, PATCH]
    action: ask
  - name: same
    hosts: [api.example.test]
    paths: ["/codex/*"]
    agents: [codex]
    action: allow
  - name: same
    hosts: [api.example.test]
    paths: ["/codex/*"]
    action: deny
  - name: port
    hosts: ["port.example.test:8443"]
    action: allow
  - hosts: [api.example.test, other.example.test, gql.example.test, mcp.example.test]
    methods: [GET, POST, DELETE, PATCH]
    action: allow
  - name: asked
    hosts: [ask.example.test, askmcp.example.test]
    action: ask
  - name: npm
    hosts: [npm.pkgs.test]
    action: allow
  - name: shut
    hosts: [shut.example.test]
    action: deny
mcp:
  - name: demo
    url: https://mcp.example.test/mcp
    default: deny
    tools:
      - match: ["read_*"]
        action: allow
      - match: ["ask_*"]
        action: ask
      - match: [codex_tool]
        agents: [codex]
        action: allow
  - name: asky
    url: https://askmcp.example.test/mcp
    default: ask
    tools:
      - match: [never]
        action: deny
graphql:
  - name: gh
    hosts: [gql.example.test]
    paths: [/graphql]
    mutations: [addComment]
`

// yes approves everything and counts.
type yes struct {
	mu sync.Mutex
	n  int
}

func (y *yes) Approve(context.Context, *RequestContext) (bool, error) {
	y.mu.Lock()
	defer y.mu.Unlock()
	y.n++
	return true, nil
}

func (y *yes) count() int {
	y.mu.Lock()
	defer y.mu.Unlock()
	return y.n
}

func explainHarness(t *testing.T, unbound string) (*harness, *yes) {
	y := &yes{}
	h := newHarnessWith(t, func(*harness) string { return strings.Replace(explainConfig, "UNBOUND", unbound, 1) },
		func(*harness, *config.Config) Hooks { return Hooks{Approver: y} })
	return h, y
}

// next waits for the audit line after the first n.
func (h *harness) next(n int) audit.Event {
	h.t.Helper()
	for range 5000 {
		if strings.Count(h.auditBuf.String(), "\n") > n {
			return h.events()[n]
		}
		time.Sleep(time.Millisecond)
	}
	h.t.Fatal("no audit line")
	return audit.Event{}
}

// TestExplainAgreesWithGateway sends requests of every kind through a real
// gateway, asks Explain about the same ones, and compares.
func TestExplainAgreesWithGateway(t *testing.T) {
	for _, unbound := range []string{"unbound_placeholder: pass", "unbound_placeholder: deny"} {
		t.Run(unbound[21:], func(t *testing.T) {
			h, y := explainHarness(t, unbound)
			n := 0
			ask := func(q Question) {
				t.Helper()
				a, err := Explain(h.cfg, q)
				if err != nil {
					t.Fatalf("%+v: %v", q, err)
				}
				before := y.count()
				h.sendQuestion(q)
				ev := h.next(n)
				n++
				want := ev.Decision
				if want == "allow" && y.count() > before {
					want = "ask"
				}
				if a.Decision != want || a.Reason != ev.Reason || a.Host != ev.Host || a.Port != ev.Port {
					t.Fatalf("%+v:\nexplain: %s %q %s:%d\ngateway: %s %q %s:%d", q, a.Decision, a.Reason, a.Host, a.Port, want, ev.Reason, ev.Host, ev.Port)
				}
				if a.HostRule == nil && ev.Rule != "" {
					t.Fatalf("%+v: no rule explained, gateway used %q", q, ev.Rule)
				}
				if a.HostRule != nil && ev.Reason != "host_not_allowed" {
					rule := a.HostRule.Rule
					if a.Decision == "deny" && a.ToolRule != nil {
						rule = a.Server + "/" + a.ToolRule.Rule
					} else if strings.HasPrefix(a.Reason, "graphql_") {
						rule = a.Guard
					}
					if rule != ev.Rule {
						t.Fatalf("%+v: explain names rule %q, gateway %q", q, rule, ev.Rule)
					}
				}
				if (a.ToolRule == nil) != (len(ev.MCPTools) == 0) || a.Server != ev.MCPServer && a.HostRule != nil && a.Decision != "deny" {
					t.Fatalf("%+v: mcp: %+v, gateway %+v", q, a, ev)
				}
				if !slices.Equal(a.Placeholder, ev.UnboundPlaceholders) {
					t.Fatalf("%+v: placeholders %v, gateway %v", q, a.Placeholder, ev.UnboundPlaceholders)
				}
			}
			hosts := []string{"https://api.example.test", "https://API.Example.test:443", "https://api.example.test:8443", "https://other.example.test", "https://port.example.test", "https://port.example.test:8443", "https://ask.example.test", "https://npm.pkgs.test", "https://shut.example.test", "https://nobody.test", "http://api.example.test", "http://nobody.test", "https://[::1]"}
			paths := []string{"/", "", "/admin/x", "/Admin/x;a=1", "/codex/x", "/codex/x/", "/v1/%2e%2e/x", "/a//b", "/@scope%2fname", "/x?k=kcp_other", "/kcp_other/y", "/y?_method=DELETE", "/y?_method=delete,GET", "/y?_method=no-such", "/%zz"}
			for _, agent := range []string{"claude-code", "codex"} {
				for _, base := range hosts {
					for _, p := range paths {
						if p == "/%zz" {
							continue
						}
						ask(Question{Agent: agent, Method: "GET", URL: base + p})
					}
					for _, m := range []string{"DELETE", "PUT", "POST", "delete"} {
						ask(Question{Agent: agent, Method: m, URL: base + "/x"})
					}
				}
				for _, u := range []string{"https://mcp.example.test/mcp", "https://mcp.example.test/elsewhere", "https://askmcp.example.test/mcp"} {
					ask(Question{Agent: agent, Method: "POST", URL: u})
					for _, tool := range []string{"read_file", "ask_me", "codex_tool", "never", "Read_file", "read_\nx", "ünï"} {
						ask(Question{Agent: agent, Method: "POST", URL: u, Tool: tool})
					}
				}
				for _, doc := range []string{"{ me }", "mutation { addComment { id } }", "mutation { deleteRef { id } }", "subscription { s }", "not graphql {"} {
					ask(Question{Agent: agent, Method: "POST", URL: "https://gql.example.test/graphql", GraphQL: doc})
					ask(Question{Agent: agent, Method: "GET", URL: "https://gql.example.test/graphql", GraphQL: doc})
				}
			}
		})
	}
}

// sendQuestion sends the request a Question describes.
func (h *harness) sendQuestion(q Question) {
	h.t.Helper()
	var body io.Reader
	u := q.URL
	switch {
	case q.Tool != "":
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": map[string]any{"name": q.Tool}})
		body = strings.NewReader(string(b))
	case q.GraphQL != "" && q.Method == http.MethodGet:
		u += "?query=" + url.QueryEscape(q.GraphQL)
	case q.GraphQL != "":
		b, _ := json.Marshal(map[string]any{"query": q.GraphQL})
		body = strings.NewReader(string(b))
	}
	req := mustReq(h.t, q.Method, u, body)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	c := *h.client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	pu := *h.proxyURL
	pu.User = urlUser(q.Agent)
	c.Transport = h.newClient(&pu, h.tgCA).Transport
	if resp, err := c.Do(req); err == nil { // a refused tunnel is an error here
		resp.Body.Close()
	}
	c.CloseIdleConnections()
}

// TestExplainSecretsAgreeWithGateway puts each placeholder in each part of a
// request and compares what the gateway swapped with what Explain says.
func TestExplainSecretsAgreeWithGateway(t *testing.T) {
	h, _ := explainHarness(t, "")
	n := 0
	for _, agent := range []string{"claude-code", "codex"} {
		h.proxyURL.User = urlUser(agent)
		h.client = h.newClient(h.proxyURL, h.tgCA)
		for _, u := range []string{"https://api.example.test/v1/x", "https://api.example.test/v2", "https://api.example.test:8443/v1/x", "https://other.example.test/v1/x", "http://api.example.test/v1/x"} {
			a, err := Explain(h.cfg, Question{Agent: agent, Method: "POST", URL: u})
			if err != nil || a.Decision != "allow" || len(a.Uses) != 3 {
				t.Fatalf("%s: %+v %v", u, a, err)
			}
			for _, use := range a.Uses {
				if (len(use.In) == 0) != (len(use.Not) > 0) {
					t.Fatalf("%s: %+v must give a place or a reason, not both or neither", u, use)
				}
				for _, where := range []string{"Authorization", "X-Api-Key", "X-Strange", "query", "path", "body"} {
					req := mustReq(t, "POST", u, nil)
					says := false
					switch where {
					case "query":
						req.URL.RawQuery = "k=" + use.Placeholder
						says = slices.Contains(use.In, secrets.InQuery)
					case "path":
						req = mustReq(t, "POST", u+"/"+use.Placeholder, nil)
						says = slices.Contains(use.In, secrets.InPath)
					case "body":
						req = mustReq(t, "POST", u, strings.NewReader("k="+use.Placeholder))
						says = slices.Contains(use.In, secrets.InBody)
					default:
						req.Header.Set(where, use.Placeholder)
						says = slices.Contains(use.In, secrets.InHeader) && (len(use.Headers) == 0 || slices.Contains(use.Headers, where))
					}
					h.do(req)
					ev := h.next(n)
					n++
					if did := slices.Contains(ev.SecretsUsed, use.Name); did != says {
						t.Fatalf("%s as %s: %s in %s: explain says %v, gateway did %v", u, agent, use.Name, where, says, did)
					}
				}
			}
		}
	}
}

func TestExplainNamesTheRightRule(t *testing.T) {
	h, _ := explainHarness(t, "")
	for _, c := range []struct {
		q      Question
		index  int
		misses string
	}{
		{Question{Agent: "codex", Method: "GET", URL: "https://api.example.test/codex/a"}, 3, `[{"Index":1,"Because":["path"]},{"Index":2,"Because":["method"]}]`},
		{Question{Agent: "claude-code", Method: "GET", URL: "https://api.example.test/codex/a"}, 4, `[{"Index":1,"Because":["path"]},{"Index":2,"Because":["method"]},{"Index":3,"Because":["agent"]}]`},
		{Question{Agent: "codex", Method: "PUT", URL: "https://other.example.test/"}, 0, `[{"Index":6,"Because":["method"]}]`},
		{Question{Agent: "codex", Method: "PUT", URL: "https://shut.example.test/"}, 9, `null`},
		{Question{Agent: "codex", Method: "GET", URL: "https://port.example.test/"}, 0, `null`},
	} {
		a, err := Explain(h.cfg, c.q)
		if err != nil {
			t.Fatal(err)
		}
		m, _ := json.Marshal(a.Misses)
		if a.HostRule == nil || a.HostRule.Index != c.index || string(m) != c.misses {
			t.Errorf("%+v: rule %+v, passed over %s", c.q, a.HostRule, m)
		}
	}
}

func TestExplainSendsNothingAndRefusesNonsense(t *testing.T) {
	h, y := explainHarness(t, "")
	key := "ghp_TYPEDBYMISTAKE1234567890"
	for _, u := range []string{"", "api.example.test", "ftp://api.example.test/" + key, "https://", "mailto:" + key, "https://api.example.test/%zz" + key, "https://a b/" + key, "https://api.example.test:99999999999999999999/" + key} {
		a, err := Explain(h.cfg, Question{Agent: "codex", Method: "GET", URL: u})
		if err == nil && a.Decision == "deny" && a.Reason == "bad_host" {
			continue
		}
		if !errors.Is(err, ErrQuestion) || strings.Contains(err.Error(), key) {
			t.Errorf("%q: %+v %v", u, a, err)
		}
	}
	for _, q := range []Question{
		{Agent: "codex", Method: "POST", URL: "https://api.example.test/x", Tool: "read_x"},
		{Agent: "codex", Method: "POST", URL: "https://api.example.test/x", GraphQL: "{ a }"},
	} {
		if _, err := Explain(h.cfg, q); !errors.Is(err, ErrQuestion) {
			t.Errorf("%+v: %v", q, err)
		}
	}
	// A document goes with parameters that are already in the URL.
	if a, err := Explain(h.cfg, Question{Agent: "codex", Method: "GET", URL: "https://gql.example.test/graphql?operationName=x", GraphQL: "mutation { deleteRef { id } }"}); err != nil || a.Reason != "graphql_mutation_not_allowed" {
		t.Errorf("document next to other parameters: %+v %v", a, err)
	}
	for _, q := range []Question{
		{Agent: "nobody", Method: "GET", URL: "https://api.example.test/"},
		{Method: "GET", URL: "https://api.example.test/"},
	} {
		if a, err := Explain(h.cfg, q); err != nil || a.Reason != "agent_auth_failed" {
			t.Errorf("%+v: %+v %v", q, a, err)
		}
	}
	if a, err := Explain(h.cfg, Question{Agent: "codex", Method: "GET", URL: "https://" + DoctorHost + "/"}); err != nil || !a.SelfCheck || a.Decision != "allow" {
		t.Errorf("self-check host: %+v %v", a, err)
	}
	if a, err := Explain(h.cfg, Question{Agent: "codex", Method: "GET", URL: "https://x:kcp_github@api.example.test/"}); err != nil || a.Decision != "allow" || len(a.Placeholder) != 0 {
		t.Errorf("placeholder as a URL password: %+v %v", a, err)
	}
	if a, err := Explain(h.cfg, Question{Agent: "codex", Method: "GET", URL: "https://x:kcp_github@other.example.test/"}); err != nil || !slices.Equal(a.Placeholder, []string{"github"}) {
		t.Errorf("placeholder as a URL password for another host: %+v %v", a, err)
	}
	own, err := config.Parse([]byte("listen: 127.0.0.1:9999\ndefault: allow\n"), t.TempDir(), func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"http://localhost:9999/", "https://127.0.0.1:9999/"} {
		if a, err := Explain(own, Question{Method: "GET", URL: u}); err != nil || a.Reason != "loop_to_kryptcode" {
			t.Errorf("%s: %+v %v", u, a, err)
		}
	}
	if len(h.dialed) != 0 || y.count() != 0 || h.auditBuf.String() != "" {
		t.Fatalf("Explain reached the gateway: dialed %v, asked %d, log %q", h.dialed, y.count(), h.auditBuf.String())
	}
}
