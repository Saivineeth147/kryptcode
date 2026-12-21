// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Package graphql reads GraphQL requests far enough to tell queries from
// mutations, and which root fields a mutation calls. It follows the
// October 2021 spec for executable documents and refuses anything it is
// not sure about: a request it cannot read is never let through as a
// query.
package graphql

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/Saivineeth147/kryptcode/internal/policy"
)

// Operation is one operation in a document.
type Operation struct {
	Type string // query, mutation or subscription
	Name string
	// Fields are the root fields the operation selects, with fragments
	// expanded and aliases resolved to the real field names.
	Fields []string
}

// Limits on what is read.
const (
	maxDepth      = 128
	maxTokens     = 200000
	maxBatch      = 50
	maxFragExpand = 10000
)

// ParseRequest reads the operations of an HTTP GraphQL request. Every
// operation in the document is returned, whatever operationName says, so
// a caller that checks them all does not depend on which one the server
// runs. Batches return the operations of every entry.
func ParseRequest(method, contentType, rawQuery string, body []byte) ([]Operation, error) {
	if !utf8.Valid(body) {
		return nil, errors.New("body is not valid UTF-8")
	}
	// Some servers also split parameters at ';', which Go does not.
	if strings.Contains(rawQuery, ";") {
		return nil, errors.New("';' in the URL parameters")
	}
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return nil, errors.New("unreadable URL parameters")
	}
	switch method {
	case "GET":
		if len(bytes.TrimSpace(body)) > 0 {
			return nil, errors.New("GET request with a body")
		}
		if err := onlyKeys(query, "query", "operationName", "variables"); err != nil {
			return nil, err
		}
		qs := query["query"]
		if len(qs) != 1 {
			return nil, errors.New("GET request needs exactly one query parameter")
		}
		if len(query["operationName"]) > 1 || len(query["variables"]) > 1 {
			return nil, errors.New("repeated operationName or variables parameter")
		}
		return ParseDocument(qs[0])
	case "POST":
	default:
		return nil, fmt.Errorf("method %s is not used for GraphQL", method)
	}
	// Parameters in the URL could be read by the server instead of, or
	// together with, the body.
	for _, k := range []string{"query", "operationName", "variables", "extensions", "documentId", "id", "queryId", "doc_id"} {
		if _, ok := query[k]; ok {
			return nil, fmt.Errorf("URL parameter %q on a POST request", k)
		}
	}
	mt := ""
	if contentType != "" {
		var params map[string]string
		if mt, params, err = mime.ParseMediaType(contentType); err != nil {
			return nil, errors.New("unreadable Content-Type")
		}
		if cs, ok := params["charset"]; ok && !strings.EqualFold(cs, "utf-8") && !strings.EqualFold(cs, "utf8") {
			return nil, fmt.Errorf("charset %s is not read", cs)
		}
	}
	switch {
	case mt == "application/graphql":
		return ParseDocument(string(body))
	case mt == "", mt == "application/json", mt == "text/plain", strings.HasPrefix(mt, "application/") && strings.HasSuffix(mt, "+json"):
		return parseJSON(body)
	default:
		return nil, fmt.Errorf("Content-Type %s is not read", mt)
	}
}

func onlyKeys(v url.Values, keys ...string) error {
	for k := range v {
		ok := false
		for _, a := range keys {
			if k == a {
				ok = true
			}
		}
		if !ok {
			return fmt.Errorf("URL parameter %q is not read", k)
		}
	}
	return nil
}

func parseJSON(body []byte) ([]Operation, error) {
	b := bytes.TrimLeft(body, " \t\r\n")
	if len(b) == 0 {
		return nil, errors.New("empty body")
	}
	if b[0] == '[' {
		var items []json.RawMessage
		if err := strictDecode(body, &items); err != nil {
			return nil, err
		}
		if len(items) == 0 || len(items) > maxBatch {
			return nil, fmt.Errorf("batch of %d requests", len(items))
		}
		var all []Operation
		for _, it := range items {
			ops, err := parseJSONObject(it)
			if err != nil {
				return nil, err
			}
			all = append(all, ops...)
		}
		return all, nil
	}
	return parseJSONObject(body)
}

// strictDecode decodes one JSON value and refuses anything after it.
func strictDecode(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("body is not JSON: %w", err)
	}
	if _, err := dec.Token(); err == nil {
		return errors.New("data after the JSON value")
	}
	return nil
}

// parseJSONObject reads {"query": ..., "operationName": ..., "variables": ...}.
// Keys are compared exactly; a repeated key, an unknown key (such as
// extensions, which carries persisted queries) or a query that is not a
// string is refused, since another JSON reader could pick another value.
func parseJSONObject(b []byte) ([]Operation, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	t, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("body is not JSON: %w", err)
	}
	if d, ok := t.(json.Delim); !ok || d != '{' {
		return nil, errors.New("request is not a JSON object")
	}
	seen := map[string]bool{}
	var q *string
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("body is not JSON: %w", err)
		}
		k, _ := kt.(string)
		if seen[k] {
			return nil, fmt.Errorf("key %q appears twice", k)
		}
		seen[k] = true
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, fmt.Errorf("body is not JSON: %w", err)
		}
		switch k {
		case "query":
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				return nil, errors.New("query is not a string")
			}
			q = &s
		case "operationName", "variables":
		default:
			return nil, fmt.Errorf("key %q is not read", k)
		}
	}
	if _, err := dec.Token(); err != nil { // closing brace
		return nil, fmt.Errorf("body is not JSON: %w", err)
	}
	if _, err := dec.Token(); err == nil {
		return nil, errors.New("data after the JSON value")
	}
	if q == nil {
		return nil, errors.New("no query in the request")
	}
	return ParseDocument(*q)
}

// ParseDocument reads an executable GraphQL document.
func ParseDocument(src string) ([]Operation, error) {
	toks, err := lex(src)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks, frags: map[string][]sel{}}
	var ops []rawOp
	for !p.eof() {
		t := p.peek()
		switch {
		case t.kind == tPunct && t.val == "{":
			s, err := p.selectionSet(0)
			if err != nil {
				return nil, err
			}
			ops = append(ops, rawOp{typ: "query", sels: s})
		case t.kind == tName && (t.val == "query" || t.val == "mutation" || t.val == "subscription"):
			op, err := p.operation()
			if err != nil {
				return nil, err
			}
			ops = append(ops, op)
		case t.kind == tName && t.val == "fragment":
			if err := p.fragment(); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("unexpected %q at the top of the document", t.val)
		}
	}
	if len(ops) == 0 {
		return nil, errors.New("document has no operation")
	}
	names := map[string]bool{}
	for _, o := range ops {
		if o.name == "" && len(ops) > 1 {
			return nil, errors.New("an unnamed operation must be the only one")
		}
		if o.name != "" && names[o.name] {
			return nil, fmt.Errorf("operation %q defined twice", o.name)
		}
		names[o.name] = true
	}
	out := make([]Operation, 0, len(ops))
	for _, o := range ops {
		x := &expander{frags: p.frags}
		fields, err := x.fields(o.sels, map[string]bool{})
		if err != nil {
			return nil, err
		}
		out = append(out, Operation{Type: o.typ, Name: o.name, Fields: fields})
	}
	return out, nil
}

// ---- lexer ----

type tokKind int

const (
	tPunct tokKind = iota
	tName
	tValue // number or string; content not needed
)

type token struct {
	kind tokKind
	val  string
}

func isNameStart(c byte) bool {
	return c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func lex(s string) ([]token, error) {
	var out []token
	i := 0
	for i < len(s) {
		if len(out) > maxTokens {
			return nil, errors.New("document too long")
		}
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',':
			i++
		case strings.HasPrefix(s[i:], "\uFEFF"):
			i += len("\uFEFF")
		case c == '#':
			// A comment runs to the end of the line. Only printable ASCII
			// is accepted in it, so no reader can see a line end here
			// that this one does not.
			i++
			for i < len(s) && s[i] != '\n' && s[i] != '\r' {
				if s[i] != '\t' && (s[i] < 0x20 || s[i] > 0x7e) {
					return nil, errors.New("comment with characters other than printable ASCII")
				}
				i++
			}
		case strings.ContainsRune("!$&():=@[]{|}", rune(c)):
			out = append(out, token{tPunct, string(c)})
			i++
		case c == '.':
			if !strings.HasPrefix(s[i:], "...") {
				return nil, errors.New("stray '.'")
			}
			out = append(out, token{tPunct, "..."})
			i += 3
		case isNameStart(c):
			j := i + 1
			for j < len(s) && (isNameStart(s[j]) || isDigit(s[j])) {
				j++
			}
			out = append(out, token{tName, s[i:j]})
			i = j
		case c == '-' || isDigit(c):
			n, err := number(s[i:])
			if err != nil {
				return nil, err
			}
			out = append(out, token{tValue, s[i : i+n]})
			i += n
		case c == '"':
			n, err := stringLen(s[i:])
			if err != nil {
				return nil, err
			}
			out = append(out, token{tValue, "\"\""})
			i += n
		default:
			return nil, fmt.Errorf("unexpected character %q", rune(c))
		}
	}
	return out, nil
}

func number(s string) (int, error) {
	i := 0
	if s[i] == '-' {
		i++
	}
	if i >= len(s) || !isDigit(s[i]) {
		return 0, errors.New("bad number")
	}
	if s[i] == '0' {
		i++
		if i < len(s) && isDigit(s[i]) {
			return 0, errors.New("number with a leading zero")
		}
	} else {
		for i < len(s) && isDigit(s[i]) {
			i++
		}
	}
	if i < len(s) && s[i] == '.' {
		i++
		if i >= len(s) || !isDigit(s[i]) {
			return 0, errors.New("bad number")
		}
		for i < len(s) && isDigit(s[i]) {
			i++
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		if i >= len(s) || !isDigit(s[i]) {
			return 0, errors.New("bad number")
		}
		for i < len(s) && isDigit(s[i]) {
			i++
		}
	}
	if i < len(s) && (s[i] == '.' || isNameStart(s[i])) {
		return 0, errors.New("bad number")
	}
	return i, nil
}

// stringLen returns the length of the string token at the start of s.
func stringLen(s string) (int, error) {
	if strings.HasPrefix(s, `"""`) {
		i := 3
		for i < len(s) {
			switch {
			case strings.HasPrefix(s[i:], `\"""`):
				i += 4
			case strings.HasPrefix(s[i:], `"""`):
				return i + 3, nil
			default:
				i++
			}
		}
		return 0, errors.New("unterminated block string")
	}
	i := 1
	for i < len(s) {
		switch s[i] {
		case '"':
			return i + 1, nil
		case '\n', '\r':
			return 0, errors.New("line break in a string")
		case '\\':
			if i+1 >= len(s) {
				return 0, errors.New("unterminated string")
			}
			switch s[i+1] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				i += 2
			case 'u':
				i += 2
				if i < len(s) && s[i] == '{' {
					j := strings.IndexByte(s[i:], '}')
					if j < 2 || j > 9 || !isHex(s[i+1:i+j]) {
						return 0, errors.New("bad unicode escape")
					}
					i += j + 1
				} else {
					if i+4 > len(s) || !isHex(s[i:i+4]) {
						return 0, errors.New("bad unicode escape")
					}
					i += 4
				}
			default:
				return 0, errors.New("bad escape in a string")
			}
		default:
			i++
		}
	}
	return 0, errors.New("unterminated string")
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isDigit(c) && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return s != ""
}

// ---- parser ----

type sel struct {
	field  string // real field name; empty for fragments
	spread string // fragment spread name
	inline []sel  // inline fragment selections
}

type rawOp struct {
	typ, name string
	sels      []sel
}

type parser struct {
	toks  []token
	pos   int
	frags map[string][]sel
}

func (p *parser) eof() bool { return p.pos >= len(p.toks) }

func (p *parser) peek() token {
	if p.eof() {
		return token{tPunct, ""}
	}
	return p.toks[p.pos]
}

func (p *parser) next() token {
	t := p.peek()
	p.pos++
	return t
}

func (p *parser) punct(v string) bool {
	t := p.peek()
	if t.kind == tPunct && t.val == v {
		p.pos++
		return true
	}
	return false
}

func (p *parser) expect(v string) error {
	if !p.punct(v) {
		return fmt.Errorf("expected %q, found %q", v, p.peek().val)
	}
	return nil
}

func (p *parser) name() (string, error) {
	t := p.next()
	if t.kind != tName {
		return "", fmt.Errorf("expected a name, found %q", t.val)
	}
	return t.val, nil
}

func (p *parser) operation() (rawOp, error) {
	op := rawOp{typ: p.next().val}
	if p.peek().kind == tName {
		op.name = p.next().val
	}
	if p.punct("(") {
		for !p.punct(")") {
			if p.eof() {
				return op, errors.New("unterminated variable definitions")
			}
			if err := p.expect("$"); err != nil {
				return op, err
			}
			if _, err := p.name(); err != nil {
				return op, err
			}
			if err := p.expect(":"); err != nil {
				return op, err
			}
			if err := p.typeRef(0); err != nil {
				return op, err
			}
			if p.punct("=") {
				if err := p.value(0); err != nil {
					return op, err
				}
			}
			if err := p.directives(); err != nil {
				return op, err
			}
		}
	}
	if err := p.directives(); err != nil {
		return op, err
	}
	s, err := p.selectionSet(0)
	op.sels = s
	return op, err
}

func (p *parser) fragment() error {
	p.next() // fragment
	n, err := p.name()
	if err != nil {
		return err
	}
	if n == "on" {
		return errors.New("a fragment cannot be named on")
	}
	if _, dup := p.frags[n]; dup {
		return fmt.Errorf("fragment %q defined twice", n)
	}
	if on, err := p.name(); err != nil || on != "on" {
		return errors.New("fragment without a type condition")
	}
	if _, err := p.name(); err != nil {
		return err
	}
	if err := p.directives(); err != nil {
		return err
	}
	s, err := p.selectionSet(0)
	if err != nil {
		return err
	}
	p.frags[n] = s
	return nil
}

func (p *parser) typeRef(depth int) error {
	if depth > maxDepth {
		return errors.New("type nested too deep")
	}
	if p.punct("[") {
		if err := p.typeRef(depth + 1); err != nil {
			return err
		}
		if err := p.expect("]"); err != nil {
			return err
		}
	} else if _, err := p.name(); err != nil {
		return err
	}
	p.punct("!")
	return nil
}

func (p *parser) directives() error {
	for p.punct("@") {
		if _, err := p.name(); err != nil {
			return err
		}
		if err := p.arguments(); err != nil {
			return err
		}
	}
	return nil
}

func (p *parser) arguments() error {
	if !p.punct("(") {
		return nil
	}
	if p.punct(")") {
		return errors.New("empty argument list")
	}
	for !p.punct(")") {
		if p.eof() {
			return errors.New("unterminated arguments")
		}
		if _, err := p.name(); err != nil {
			return err
		}
		if err := p.expect(":"); err != nil {
			return err
		}
		if err := p.value(0); err != nil {
			return err
		}
	}
	return nil
}

func (p *parser) value(depth int) error {
	if depth > maxDepth {
		return errors.New("value nested too deep")
	}
	t := p.next()
	switch {
	case t.kind == tValue || t.kind == tName:
		return nil
	case t.kind == tPunct && t.val == "$":
		_, err := p.name()
		return err
	case t.kind == tPunct && t.val == "[":
		for !p.punct("]") {
			if p.eof() {
				return errors.New("unterminated list")
			}
			if err := p.value(depth + 1); err != nil {
				return err
			}
		}
		return nil
	case t.kind == tPunct && t.val == "{":
		for !p.punct("}") {
			if p.eof() {
				return errors.New("unterminated object")
			}
			if _, err := p.name(); err != nil {
				return err
			}
			if err := p.expect(":"); err != nil {
				return err
			}
			if err := p.value(depth + 1); err != nil {
				return err
			}
		}
		return nil
	}
	return fmt.Errorf("unexpected %q in a value", t.val)
}

func (p *parser) selectionSet(depth int) ([]sel, error) {
	if depth > maxDepth {
		return nil, errors.New("selections nested too deep")
	}
	if err := p.expect("{"); err != nil {
		return nil, err
	}
	var out []sel
	for !p.punct("}") {
		if p.eof() {
			return nil, errors.New("unterminated selection set")
		}
		if p.punct("...") {
			t := p.peek()
			if t.kind == tName && t.val != "on" {
				p.pos++
				if err := p.directives(); err != nil {
					return nil, err
				}
				out = append(out, sel{spread: t.val})
				continue
			}
			if t.kind == tName && t.val == "on" {
				p.pos++
				if _, err := p.name(); err != nil {
					return nil, err
				}
			}
			if err := p.directives(); err != nil {
				return nil, err
			}
			in, err := p.selectionSet(depth + 1)
			if err != nil {
				return nil, err
			}
			out = append(out, sel{inline: in})
			continue
		}
		n, err := p.name()
		if err != nil {
			return nil, err
		}
		if p.punct(":") {
			if n, err = p.name(); err != nil {
				return nil, err
			}
		}
		if err := p.arguments(); err != nil {
			return nil, err
		}
		if err := p.directives(); err != nil {
			return nil, err
		}
		if t := p.peek(); t.kind == tPunct && t.val == "{" {
			if _, err := p.selectionSet(depth + 1); err != nil {
				return nil, err
			}
		}
		out = append(out, sel{field: n})
	}
	if len(out) == 0 {
		return nil, errors.New("empty selection set")
	}
	return out, nil
}

type expander struct {
	frags map[string][]sel
	steps int
}

// fields lists the root fields of a selection set, following fragment
// spreads and inline fragments. A missing or cyclic fragment is an error.
func (x *expander) fields(ss []sel, active map[string]bool) ([]string, error) {
	var out []string
	for _, s := range ss {
		x.steps++
		if x.steps > maxFragExpand {
			return nil, errors.New("fragments expand too far")
		}
		switch {
		case s.field != "":
			out = append(out, s.field)
		case s.spread != "":
			fs, ok := x.frags[s.spread]
			if !ok {
				return nil, fmt.Errorf("fragment %q is not defined", s.spread)
			}
			if active[s.spread] {
				return nil, fmt.Errorf("fragment %q spreads itself", s.spread)
			}
			active[s.spread] = true
			sub, err := x.fields(fs, active)
			delete(active, s.spread)
			if err != nil {
				return nil, err
			}
			out = append(out, sub...)
		default:
			sub, err := x.fields(s.inline, active)
			if err != nil {
				return nil, err
			}
			out = append(out, sub...)
		}
	}
	return out, nil
}

// Guard holds the GraphQL rules for one endpoint. Queries are always
// allowed (the HTTP rules already decided the endpoint may be read),
// subscriptions are always refused, and a mutation is allowed only if
// every root field it calls is allowed.
type Guard struct {
	Name  string
	Hosts []policy.HostPattern
	Paths []string // globs, matched loosely so other spellings are guarded too
	// AllMutations allows every mutation not in Deny.
	AllMutations bool
	Allow        map[string]bool
	Deny         map[string]bool
}

// Covers reports whether the guard applies to a request.
func (g *Guard) Covers(host string, port int, path string) bool {
	if !g.OnHost(host, port) {
		return false
	}
	loose := policy.Loosen(path)
	for _, p := range g.Paths {
		if policy.MatchPath(policy.Loosen(p), loose) {
			return true
		}
	}
	return false
}

// OnHost reports whether the guard applies to any path on this host.
func (g *Guard) OnHost(host string, port int) bool {
	for _, h := range g.Hosts {
		if h.Match(host, port) {
			return true
		}
	}
	return false
}

// Check returns "" if every operation may run, or the reason it may not
// and the field or operation type that caused it.
func (g *Guard) Check(ops []Operation) (reason, what string) {
	for _, o := range ops {
		switch o.Type {
		case "query":
			continue
		case "mutation":
		default:
			return "graphql_subscription", o.Type
		}
		for _, f := range o.Fields {
			if f == "__typename" {
				continue
			}
			if g.Deny[f] || (!g.AllMutations && !g.Allow[f]) {
				return "graphql_mutation_not_allowed", f
			}
		}
	}
	return "", ""
}
