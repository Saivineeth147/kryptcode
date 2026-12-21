// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package graphql

import (
	"encoding/json"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func summary(ops []Operation) string {
	var b []string
	for _, o := range ops {
		b = append(b, o.Type+":"+strings.Join(o.Fields, ","))
	}
	return strings.Join(b, " ")
}

func TestParseDocument(t *testing.T) {
	cases := []struct {
		doc, want string
	}{
		{`{ viewer { login } }`, "query:viewer"},
		{`query Q($n: Int = 3, $ids: [ID!]!) @dir(a: 1) { repository(owner: "a", name: "b") { issues(first: $n) { nodes { id } } } }`, "query:repository"},
		{`mutation { addComment(input: {subjectId: "x", body: "hi"}) { clientMutationId } }`, "mutation:addComment"},
		{`mutation M { safe: mergePullRequest(input: {pullRequestId: "x"}) { clientMutationId } }`, "mutation:mergePullRequest"},
		{`mutation { ...F } fragment F on Mutation { updateRef(input: {}) { clientMutationId } }`, "mutation:updateRef"},
		{`mutation { ... on Mutation { deleteRef(input: {}) { clientMutationId } } }`, "mutation:deleteRef"},
		{`mutation { ... @include(if: true) { deleteRef(input: {}) { x } } }`, "mutation:deleteRef"},
		{`fragment A on Mutation { ...B } fragment B on Mutation { a: deleteRef(input: {}) { x } } mutation { ...A __typename }`, "mutation:deleteRef,__typename"},
		{`query A { viewer { login } } mutation B { deleteRef(input: {}) { x } }`, "query:viewer mutation:deleteRef"},
		{`subscription { s }`, "subscription:s"},
		{"# comment { mutation }\n{ a }", "query:a"},
		{"{ a(s: \"\"\"block \\\"\"\" with } mutation\"\"\") }", "query:a"},
		{`{ a(s: "esc \" } \\ \u00e9 \u{1F600}") }`, "query:a"},
		{"\uFEFF{ a, b, }", "query:a,b"},
		{`{ a(n: -1.5e3, x: [1, {y: null}], e: ENUM) }`, "query:a"},
		{`query { mutation: a }`, "query:a"},
	}
	for _, c := range cases {
		ops, err := ParseDocument(c.doc)
		if err != nil {
			t.Errorf("%q: %v", c.doc, err)
			continue
		}
		if got := summary(ops); got != c.want {
			t.Errorf("%q: got %q, want %q", c.doc, got, c.want)
		}
	}
}

func TestParseDocumentRefuses(t *testing.T) {
	for _, doc := range []string{
		``,
		`   `,
		`# only a comment`,
		`{ }`,
		`{ a`,
		`mutation { a } mutation { b }`,
		`query A { a } { b }`,
		`query A { a } query A { b }`,
		`mutation { ...Missing }`,
		`mutation { ...A } fragment A on M { ...A }`,
		`fragment A on M { a } fragment A on M { b } { a }`,
		`fragment on on M { a } { a }`,
		`type Query { a: Int }`,
		`schema { query: Q }`,
		`extend type Q { a: Int }`,
		`{ a(x: 01) }`,
		`{ a(x: 1.) }`,
		`{ a(x: 1a) }`,
		`{ a(s: "unterminated) }`,
		"{ a(s: \"line\nbreak\") }",
		`{ a(s: "\q") }`,
		`{ a(s: "\u12") }`,
		`{ a(s: """open) }`,
		`{ a() }`,
		`{ a } ;`,
		`{ a } .`,
		"# comment with \u2028 line separator\nmutation { deleteRef }",
		"# comment with a control \x0b char\n{ a }",
		"{ a } \u00a0",
		"{ a }\x00",
		`{ a(x: $) }`,
		`query ($a Int) { a }`,
		strings.Repeat("{ a ", 200) + strings.Repeat("}", 200),
		`{ a(x: ` + strings.Repeat("[", 200) + strings.Repeat("]", 200) + `) }`,
	} {
		if ops, err := ParseDocument(doc); err == nil {
			t.Errorf("%q: accepted as %s", doc, summary(ops))
		}
	}
}

func TestFragmentFanOutIsBounded(t *testing.T) {
	// Each fragment spreads the next one twice: 2^30 root fields if
	// expanded naively.
	var b strings.Builder
	b.WriteString("mutation { ...F0 }\n")
	for i := 0; i < 30; i++ {
		b.WriteString("fragment F" + strconv.Itoa(i) + " on M { ...F" + strconv.Itoa(i+1) + " ...F" + strconv.Itoa(i+1) + " }\n")
	}
	b.WriteString("fragment F30 on M { deleteRef }\n")
	if _, err := ParseDocument(b.String()); err == nil {
		t.Fatal("exponential fragments accepted")
	}
}

func body(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func TestParseRequest(t *testing.T) {
	q := url.Values{"query": {`{ viewer { login } }`}}.Encode()
	cases := []struct {
		name, method, ct, raw string
		body                  []byte
		want                  string
	}{
		{"json", "POST", "application/json", "", body(map[string]any{"query": "mutation { addComment(input: {}) { x } }", "variables": map[string]any{"a": 1}, "operationName": nil}), "mutation:addComment"},
		{"json charset", "POST", "application/json; charset=utf-8", "", body(map[string]any{"query": "{ a }"}), "query:a"},
		{"no content type", "POST", "", "", body(map[string]any{"query": "{ a }"}), "query:a"},
		{"graphql body", "POST", "application/graphql", "", []byte("mutation { deleteRef }"), "mutation:deleteRef"},
		{"batch", "POST", "application/json", "", []byte(`[{"query":"{ a }"},{"query":"mutation { deleteRef }"}]`), "query:a mutation:deleteRef"},
		{"operationName does not hide others", "POST", "application/json", "", body(map[string]any{"query": "query A { a } mutation B { deleteRef }", "operationName": "A"}), "query:a mutation:deleteRef"},
		{"escaped key", "POST", "application/json", "", []byte(`{"\u0071uery":"mutation { deleteRef }"}`), "mutation:deleteRef"},
		{"get", "GET", "", q, nil, "query:viewer"},
	}
	for _, c := range cases {
		ops, err := ParseRequest(c.method, c.ct, c.raw, c.body)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if got := summary(ops); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestParseRequestRefuses(t *testing.T) {
	ok := body(map[string]any{"query": "{ a }"})
	cases := []struct {
		name, method, ct, raw string
		body                  []byte
	}{
		{"duplicate key", "POST", "application/json", "", []byte(`{"query":"{ a }","query":"mutation { deleteRef }"}`)},
		{"case variant key", "POST", "application/json", "", []byte(`{"query":"{ a }","Query":"mutation { deleteRef }"}`)},
		{"persisted query", "POST", "application/json", "", []byte(`{"extensions":{"persistedQuery":{"version":1,"sha256Hash":"ab"}}}`)},
		{"persisted query with text", "POST", "application/json", "", []byte(`{"query":"{ a }","extensions":{"persistedQuery":{"version":1,"sha256Hash":"ab"}}}`)},
		{"document id", "POST", "application/json", "", []byte(`{"documentId":"x"}`)},
		{"no query", "POST", "application/json", "", []byte(`{"variables":{}}`)},
		{"null query", "POST", "application/json", "", []byte(`{"query":null}`)},
		{"query not string", "POST", "application/json", "", []byte(`{"query":["mutation { deleteRef }"]}`)},
		{"trailing data", "POST", "application/json", "", append(append([]byte{}, ok...), []byte(`{"query":"mutation { deleteRef }"}`)...)},
		{"not json", "POST", "application/json", "", []byte(`query=mutation`)},
		{"empty", "POST", "application/json", "", nil},
		{"empty batch", "POST", "application/json", "", []byte(`[]`)},
		{"batch with bad entry", "POST", "application/json", "", []byte(`[{"query":"{ a }"},{"extensions":{}}]`)},
		{"big batch", "POST", "application/json", "", []byte("[" + strings.TrimSuffix(strings.Repeat(`{"query":"{ a }"},`, 51), ",") + "]")},
		{"form body", "POST", "application/x-www-form-urlencoded", "", []byte(`query=%7B+a+%7D`)},
		{"multipart", "POST", "multipart/form-data; boundary=x", "", ok},
		{"utf-16", "POST", "application/json; charset=utf-16", "", ok},
		{"bad content type", "POST", "application/json; ;", "", ok},
		{"invalid utf-8", "POST", "application/json", "", []byte("{\"query\":\"{ a }\xff\"}")},
		{"query in URL on POST", "POST", "application/json", "query=mutation+%7B+deleteRef+%7D", ok},
		{"extensions in URL on POST", "POST", "application/json", "extensions=%7B%7D", ok},
		{"semicolon in URL", "POST", "application/json", "a=1;query=x", ok},
		{"get without query", "GET", "", "", nil},
		{"get with two queries", "GET", "", "query=%7Ba%7D&query=mutation+%7BdeleteRef%7D", nil},
		{"get with extensions", "GET", "", "query=%7Ba%7D&extensions=%7B%7D", nil},
		{"get with body", "GET", "", "query=%7Ba%7D", ok},
		{"get with semicolon", "GET", "", "query=%7Ba%7D;query=mutation", nil},
		{"put", "PUT", "application/json", "", ok},
	}
	for _, c := range cases {
		if ops, err := ParseRequest(c.method, c.ct, c.raw, c.body); err == nil {
			t.Errorf("%s: accepted as %s", c.name, summary(ops))
		}
	}
}

func FuzzParseDocument(f *testing.F) {
	for _, s := range []string{`{ a }`, `mutation { ...F } fragment F on M { b }`, `query($a: [Int!] = [1]) { a(x: {y: "z"}) @d }`, "{ a(s: \"\"\"x\"\"\") }"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		ops, err := ParseDocument(s)
		if err != nil {
			return
		}
		if len(ops) == 0 {
			t.Fatal("no operations and no error")
		}
		for _, o := range ops {
			if o.Type != "query" && o.Type != "mutation" && o.Type != "subscription" {
				t.Fatalf("type %q", o.Type)
			}
		}
		// Prefixing a comment must not change what is read.
		again, err := ParseDocument("# x\n" + s)
		if err != nil || !reflect.DeepEqual(ops, again) {
			t.Fatalf("comment changed the result: %v", err)
		}
	})
}
