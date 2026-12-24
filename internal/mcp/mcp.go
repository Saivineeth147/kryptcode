// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Package mcp applies per-tool policy to MCP traffic over HTTP. It reads
// JSON-RPC messages strictly, so that a message KryptCode cannot read the
// same way as the server is refused instead of passed on.
package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Saivineeth147/kryptcode/internal/policy"
)

// ToolRule is one line of tool policy. Empty Agents matches every agent.
type ToolRule struct {
	Name   string
	Tools  []string // globs: '*' any run of characters, '?' one character
	Agents []string
	Action policy.Action
}

// Server is one MCP server. Every request with a body sent to its host and
// port is read as JSON-RPC.
type Server struct {
	Name       string
	URL        string
	Host       string // normalized
	Port       int
	Rules      []ToolRule
	Default    policy.Action
	HideDenied bool
}

// Decide returns the action for one tool call.
func (s *Server) Decide(agent, tool string) policy.Decision {
	for i := range s.Rules {
		r := &s.Rules[i]
		if !matchAgent(r.Agents, agent) {
			continue
		}
		for _, g := range r.Tools {
			if Glob(g, tool) {
				return policy.Decision{Action: r.Action, Rule: r.Name, Index: i + 1}
			}
		}
	}
	return policy.Decision{Action: s.Default, Rule: "default"}
}

func matchAgent(list []string, agent string) bool {
	if len(list) == 0 {
		return true
	}
	for _, a := range list {
		if a == agent {
			return true
		}
	}
	return false
}

// Glob matches s against g, where '*' matches any run of characters
// (including '/') and '?' matches one character. Matching is case
// sensitive, as MCP tool names are.
func Glob(g, s string) bool {
	// Iterative match with one backtrack point, linear in practice.
	gi, si := 0, 0
	star, mark := -1, 0
	for si < len(s) {
		switch {
		case gi < len(g) && g[gi] == '*':
			star, mark = gi, si
			gi++
		case gi < len(g) && g[gi] == '?':
			_, w := utf8.DecodeRuneInString(s[si:])
			gi++
			si += w
		case gi < len(g) && g[gi] == s[si]:
			gi++
			si++
		case star >= 0:
			gi = star + 1
			_, w := utf8.DecodeRuneInString(s[mark:])
			mark += w
			si = mark
		default:
			return false
		}
	}
	for gi < len(g) && g[gi] == '*' {
		gi++
	}
	return gi == len(g)
}

// Call is one JSON-RPC message from the agent.
type Call struct {
	Method string // empty for a response to a server request
	Tool   string // set for tools/call
	Args   string // compact JSON of a tools/call's arguments, if any
	ID     string // compact JSON of the id; empty for notifications
}

// ErrBadMessage marks input that is not a well-formed JSON-RPC message.
var ErrBadMessage = errors.New("not a valid JSON-RPC message")

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrBadMessage, fmt.Sprintf(format, a...))
}

// Parse reads one message or a batch. It refuses invalid UTF-8, trailing
// data, duplicate keys in the message or its params, and a tools/call
// without a string tool name: a server could read any of these
// differently from KryptCode.
func Parse(body []byte) ([]Call, error) {
	if !utf8.Valid(body) {
		return nil, bad("invalid UTF-8")
	}
	if !json.Valid(body) {
		return nil, bad("invalid JSON")
	}
	b := bytes.TrimSpace(body)
	if len(b) > 0 && b[0] == '[' {
		var items []json.RawMessage
		if err := json.Unmarshal(b, &items); err != nil {
			return nil, bad("%v", err)
		}
		if len(items) == 0 {
			return nil, bad("empty batch")
		}
		out := make([]Call, 0, len(items))
		for _, it := range items {
			c, err := parseOne(it)
			if err != nil {
				return nil, err
			}
			out = append(out, c)
		}
		return out, nil
	}
	c, err := parseOne(b)
	if err != nil {
		return nil, err
	}
	return []Call{c}, nil
}

func parseOne(raw []byte) (Call, error) {
	m, err := object(raw)
	if err != nil {
		return Call{}, err
	}
	var c Call
	if id, ok := m["id"]; ok {
		var buf bytes.Buffer
		if err := json.Compact(&buf, id); err != nil {
			return Call{}, bad("%v", err)
		}
		c.ID = buf.String()
	}
	mraw, ok := m["method"]
	if !ok {
		_, res := m["result"]
		_, er := m["error"]
		if (res || er) && c.ID != "" {
			return c, nil // a reply to a request the server sent
		}
		return Call{}, bad("no method")
	}
	if err := json.Unmarshal(mraw, &c.Method); err != nil {
		return Call{}, bad("method is not a string")
	}
	if c.Method != "tools/call" {
		return c, nil
	}
	praw, ok := m["params"]
	if !ok {
		return Call{}, bad("tools/call without params")
	}
	p, err := object(praw)
	if err != nil {
		return Call{}, err
	}
	// The person approving an ask sees the arguments as KryptCode reads
	// them, so nothing in them may read differently to the server.
	if err := uniqueKeys(praw); err != nil {
		return Call{}, err
	}
	nraw, ok := p["name"]
	if !ok {
		return Call{}, bad("tools/call without a tool name")
	}
	if err := json.Unmarshal(nraw, &c.Tool); err != nil || c.Tool == "" {
		return Call{}, bad("tool name is not a non-empty string")
	}
	if a, ok := p["arguments"]; ok {
		var buf bytes.Buffer
		if err := json.Compact(&buf, a); err != nil {
			return Call{}, bad("%v", err)
		}
		c.Args = buf.String()
	}
	return c, nil
}

// keyNames are the keys KryptCode reads. A key that differs from one of
// them only in case is refused, because some servers (Go's encoding/json
// among them) match keys without regard to case, including the Unicode
// folds of 's' and 'k'.
var keyNames = []string{"jsonrpc", "id", "method", "params", "name", "arguments", "result", "error"}

// object decodes a JSON object with unique keys. Servers differ on which
// duplicate wins, so duplicates are refused. raw must already be valid
// JSON.
func object(raw []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return nil, bad("%v", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, bad("not an object")
	}
	m := map[string]json.RawMessage{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, bad("%v", err)
		}
		k, _ := kt.(string) // object keys are always strings
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, bad("%v", err)
		}
		if _, dup := m[k]; dup {
			return nil, bad("duplicate key %q", k)
		}
		for _, n := range keyNames {
			if k != n && strings.EqualFold(k, n) {
				return nil, bad("key %q differs from %q only in case", k, n)
			}
		}
		m[k] = v
	}
	return m, nil
}

// uniqueKeys refuses any object, at any depth of raw, with two keys that
// are equal or differ only in case: JSON readers disagree on which one wins
// (Go's encoding/json also matches keys without regard to case), so the
// server could run a different value from the one checked and shown.
// raw must already be valid JSON.
func uniqueKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	// One entry per open object or array: the folded keys seen so far for
	// an object, nil for an array. expectKey is true when the next token of
	// the innermost object is a key (or its closing brace).
	var stack []map[string]bool
	expectKey := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return bad("%v", err)
		}
		inObj := len(stack) > 0 && stack[len(stack)-1] != nil
		if k, isKey := tok.(string); isKey && inObj && expectKey {
			f := foldKey(k)
			if stack[len(stack)-1][f] {
				return bad("arguments repeat key %q (or a key that differs only in case)", k)
			}
			stack[len(stack)-1][f] = true
			expectKey = false
			continue
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, map[string]bool{})
			expectKey = true
			continue
		case json.Delim('['):
			stack = append(stack, nil)
			expectKey = false
			continue
		case json.Delim('}'), json.Delim(']'):
			stack = stack[:len(stack)-1]
		}
		// A value (scalar or a closed object or array) ended: in an object,
		// a key comes next.
		expectKey = len(stack) > 0 && stack[len(stack)-1] != nil
	}
}

// foldKey maps every rune to the smallest rune of its Unicode simple
// folding orbit, so keys that encoding/json would match (including the
// Kelvin sign and long s) map to the same string.
func foldKey(k string) string {
	var b strings.Builder
	for _, r := range k {
		m := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			m = min(m, f)
		}
		b.WriteRune(m)
	}
	return b.String()
}

// FilterToolsList removes tools that keep rejects from every response in
// msg (one message or a batch) whose id is in ids. It reports whether
// anything was removed. Input it cannot read is returned unchanged: the
// list only hides tools, the call check is what blocks them.
func FilterToolsList(msg []byte, ids map[string]bool, keep func(string) bool) ([]byte, int) {
	b := bytes.TrimSpace(msg)
	if len(b) > 0 && b[0] == '[' {
		var items []json.RawMessage
		if json.Unmarshal(b, &items) != nil {
			return msg, 0
		}
		total := 0
		for i, it := range items {
			nb, n := filterOne(it, ids, keep)
			items[i] = nb
			total += n
		}
		if total == 0 {
			return msg, 0
		}
		out, err := json.Marshal(items)
		if err != nil {
			return msg, 0
		}
		return out, total
	}
	return filterOne(b, ids, keep)
}

func filterOne(raw []byte, ids map[string]bool, keep func(string) bool) ([]byte, int) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return raw, 0
	}
	var id bytes.Buffer
	if m["id"] == nil || json.Compact(&id, m["id"]) != nil || !ids[id.String()] {
		return raw, 0
	}
	var res map[string]json.RawMessage
	if json.Unmarshal(m["result"], &res) != nil {
		return raw, 0
	}
	var tools []json.RawMessage
	if json.Unmarshal(res["tools"], &tools) != nil {
		return raw, 0
	}
	kept := make([]json.RawMessage, 0, len(tools))
	for _, t := range tools {
		var named struct {
			Name *string `json:"name"`
		}
		if json.Unmarshal(t, &named) == nil && named.Name != nil && !keep(*named.Name) {
			continue
		}
		kept = append(kept, t)
	}
	removed := len(tools) - len(kept)
	if removed == 0 {
		return raw, 0
	}
	var err error
	if res["tools"], err = json.Marshal(kept); err != nil {
		return raw, 0
	}
	if m["result"], err = json.Marshal(res); err != nil {
		return raw, 0
	}
	out, err := json.Marshal(m)
	if err != nil {
		return raw, 0
	}
	return out, removed
}
