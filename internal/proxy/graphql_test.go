// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"strings"
	"testing"
)

const graphqlConfig = baseConfig + `
graphql:
  - name: gh
    hosts: [api.example.test]
    paths: [/graphql]
    mutations: [addComment]
`

func gqlReq(t *testing.T, u, body string) *http.Request {
	t.Helper()
	req := mustReq(t, "POST", u, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer kcp_github")
	return req
}

func TestGraphQLGuard(t *testing.T) {
	h := newHarness(t, graphqlConfig)
	allowed := []string{
		`{"query":"query { viewer { login } }"}`,
		`{"query":"mutation { addComment(input: {subjectId: \"x\", body: \"y\"}) { clientMutationId } }"}`,
		`{"query":"mutation { a: addComment(input: {}) { x } __typename }"}`,
	}
	for _, b := range allowed {
		resp, body := h.do(gqlReq(t, "https://api.example.test/graphql", b))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d %s", b, resp.StatusCode, body)
		}
	}
	up := h.seenAt("api.example.test")
	if len(up) != len(allowed) {
		t.Fatalf("upstream saw %d requests, want %d", len(up), len(allowed))
	}
	if got := up[0].Header["Authorization"]; len(got) != 1 || got[0] != "Bearer "+ghSecret {
		t.Fatalf("placeholder not swapped on an allowed query: %v", got)
	}

	refused := map[string]int{
		`{"query":"mutation { mergePullRequest(input: {pullRequestId: \"x\"}) { clientMutationId } }"}`:          http.StatusForbidden,
		`{"query":"mutation { addComment(input: {}) { x } deleteRef(input: {}) { x } }"}`:                        http.StatusForbidden,
		`{"query":"mutation { addComment: deleteRef(input: {}) { x } }"}`:                                        http.StatusForbidden,
		`{"query":"mutation { ...F } fragment F on Mutation { updateRef(input: {}) { x } }"}`:                    http.StatusForbidden,
		`{"query":"query A { viewer { login } } mutation B { deleteRef(input: {}) { x } }","operationName":"A"}`: http.StatusForbidden,
		`[{"query":"{ viewer { login } }"},{"query":"mutation { deleteRef(input: {}) { x } }"}]`:                 http.StatusForbidden,
		`{"query":"subscription { s }"}`: http.StatusForbidden,
		`{"query":"{ viewer { login } }","query":"mutation { deleteRef(input: {}) { x } }"}`: http.StatusBadRequest,
		`{"extensions":{"persistedQuery":{"version":1,"sha256Hash":"abc"}}}`:                 http.StatusBadRequest,
		`not json`: http.StatusBadRequest,
		``:         http.StatusBadRequest,
		`{"query":"# hidden \u2028 mutation { deleteRef(input: {}) { x } }\n{ viewer { login } }"}`: http.StatusBadRequest,
	}
	for b, want := range refused {
		resp, body := h.do(gqlReq(t, "https://api.example.test/graphql", b))
		if resp.StatusCode != want {
			t.Errorf("%s: status %d, want %d: %s", b, resp.StatusCode, want, body)
		}
	}
	// Other spellings of the endpoint are guarded too.
	for _, u := range []string{"https://api.example.test/GraphQL", "https://api.example.test/graphql/", "https://api.example.test/graphql;x"} {
		resp, _ := h.do(gqlReq(t, u, `{"query":"mutation { deleteRef(input: {}) { x } }"}`))
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: status %d", u, resp.StatusCode)
		}
	}
	// A mutation in the URL of a POST, a form body, and GET without a query.
	for _, c := range []struct{ method, u, ct, body string }{
		{"POST", "https://api.example.test/graphql?query=mutation%7BdeleteRef%7D", "application/json", `{"query":"{ a }"}`},
		{"POST", "https://api.example.test/graphql", "application/x-www-form-urlencoded", `query=mutation%7BdeleteRef%7D`},
		{"GET", "https://api.example.test/graphql", "", ``},
		{"PUT", "https://api.example.test/graphql", "application/json", `{"query":"{ a }"}`},
	} {
		req := mustReq(t, c.method, c.u, strings.NewReader(c.body))
		if c.ct != "" {
			req.Header.Set("Content-Type", c.ct)
		}
		resp, _ := h.do(req)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s %s %s: status %d", c.method, c.u, c.ct, resp.StatusCode)
		}
	}
	// Compressed bodies are read too.
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(`{"query":"mutation { deleteRef(input: {}) { x } }"}`))
	zw.Close()
	req := gqlReq(t, "https://api.example.test/graphql", gz.String())
	req.Header.Set("Content-Encoding", "gzip")
	if resp, _ := h.do(req); resp.StatusCode != http.StatusForbidden {
		t.Errorf("gzip mutation: status %d", resp.StatusCode)
	}
	req = gqlReq(t, "https://api.example.test/graphql", "x")
	req.Header.Set("Content-Encoding", "br")
	if resp, _ := h.do(req); resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("unknown encoding: status %d", resp.StatusCode)
	}
	if n := len(h.seenAt("api.example.test")); n != len(allowed) {
		t.Fatalf("refused requests reached the server: %d", n-len(allowed))
	}
	ev := h.lastEvent()
	if ev.Reason == "" {
		t.Fatalf("no reason on a refused request: %+v", ev)
	}
}

func TestGraphQLGuardEncodedSlash(t *testing.T) {
	// A host with a GraphQL guard keeps the strict path check even when
	// no rule looks at the path.
	cfg := strings.Replace(graphqlConfig, "hosts: [api.example.test]\n    paths: [/graphql]", "hosts: [other.example.test]\n    paths: [/graphql]", 1)
	h := newHarness(t, cfg)
	resp, _ := h.do(mustReq(t, "GET", "https://other.example.test/@scope%2fname", nil))
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

const scopedConfig = `
listen: 127.0.0.1:0
require_agent_auth: true
unbound_placeholder: pass
agents:
  - name: claude-code
    token_env: TG_TOKEN
secrets:
  - name: github
    from_env: GH
    hosts: [api.example.test, other.example.test]
    paths: ["/repos/me/mine", "/repos/me/mine/**", "/me/mine/releases/download/**"]
rules:
  - name: all
    hosts: [api.example.test, other.example.test]
    action: allow
`

func TestSecretPaths(t *testing.T) {
	h := newHarness(t, scopedConfig)
	cases := []struct {
		u    string
		real bool
	}{
		{"https://api.example.test/repos/me/mine", true},
		{"https://api.example.test/repos/me/mine/issues", true},
		{"https://other.example.test/me/mine/releases/download/v1/a.tgz", true},
		{"https://api.example.test/repos/me/other", false},
		{"https://api.example.test/repos/me/mine2", false},
		{"https://api.example.test/repos/ME/mine/issues", false},
		{"https://other.example.test/them/theirs/releases/download/v1/a.tgz", false},
		{"https://other.example.test/me/mine/releases/download", true}, // ** also matches no segment, as in rules
	}
	for _, c := range cases {
		req := mustReq(t, "GET", c.u, nil)
		req.Header.Set("Authorization", "Bearer kcp_github")
		resp, body := h.do(req)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d %s", c.u, resp.StatusCode, body)
		}
		up := h.seenAt(strings.SplitN(strings.TrimPrefix(c.u, "https://"), "/", 2)[0])
		got := up[len(up)-1].Header["Authorization"][0]
		if want := map[bool]string{true: "Bearer " + ghSecret, false: "Bearer kcp_github"}[c.real]; got != want {
			t.Errorf("%s: upstream got %q, want %q", c.u, got, want)
		}
	}
	// Paths a server could read as another resource are refused before
	// any secret is swapped: encoded slashes on a host with a path-scoped
	// secret, and dot segments with path parameters everywhere.
	n := len(h.seenAt("api.example.test")) + len(h.seenAt("other.example.test"))
	for _, u := range []string{
		"https://other.example.test/me%2fmine/releases/download/v1/a",
		"https://api.example.test/repos/me/mine/..;/other",
		"https://api.example.test/repos/me/mine/..;x=1/other",
		"https://api.example.test/repos/me/mine/..%3b/other",
		"https://api.example.test/repos/me/mine/.;/x",
		"https://api.example.test/repos/me/mine/;/x",
	} {
		req := mustReq(t, "GET", u, nil)
		req.Header.Set("Authorization", "Bearer kcp_github")
		if resp, _ := h.do(req); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d", u, resp.StatusCode)
		}
	}
	if m := len(h.seenAt("api.example.test")) + len(h.seenAt("other.example.test")); m != n {
		t.Fatalf("%d refused requests reached the server", m-n)
	}
}
