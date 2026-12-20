// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/Saivineeth147/kryptcode/internal/policy"
)

func TestParse(t *testing.T) {
	ok := []struct {
		body string
		want []Call
	}{
		{
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/x"}}}`,
			[]Call{{Method: "tools/call", Tool: "read_file", ID: "1", Args: `{"path":"/x"}`}},
		},
		{` {"jsonrpc":"2.0","id":"a b","method":"tools/list"} `, []Call{{Method: "tools/list", ID: `"a b"`}}},
		{`{"jsonrpc":"2.0","method":"notifications/initialized"}`, []Call{{Method: "notifications/initialized"}}},
		{`{"jsonrpc":"2.0","id":7,"result":{}}`, []Call{{ID: "7"}}},
		{`{"jsonrpc":"2.0","id":7,"error":{"code":1,"message":"x"}}`, []Call{{ID: "7"}}},
		{
			`[{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","method":"tools/call","params":{"name":"x"}}]`,
			[]Call{{Method: "tools/list", ID: "1"}, {Method: "tools/call", Tool: "x"}},
		},
		// An escaped key decodes to the same name a server sees.
		{
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"\u006eame":"del"}}`,
			[]Call{{Method: "tools/call", Tool: "del", ID: "1"}},
		},
		// What agents send: a nested object followed by more keys, at
		// several depths, and _meta after the arguments.
		{
			`{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"echo","arguments":{"message":"m"},"_meta":{"progressToken":3}}}`,
			[]Call{{Method: "tools/call", Tool: "echo", ID: "20", Args: `{"message":"m"}`}},
		},
		{
			`{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"_meta":{"a":{"b":[]},"c":[{},{"d":1}],"e":"x"},"name":"echo","arguments":{"o":{"p":{}},"q":[[1],[2]],"r":null}}}`,
			[]Call{{Method: "tools/call", Tool: "echo", ID: "21", Args: `{"o":{"p":{}},"q":[[1],[2]],"r":null}`}},
		},
		{
			`{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"echo","arguments":{"k":"v","nested":{"k":"v"}}}}`,
			[]Call{{Method: "tools/call", Tool: "echo", ID: "22", Args: `{"k":"v","nested":{"k":"v"}}`}},
		},
		// The same key in separate objects is fine.
		{
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"a":[{"p":1},{"p":2}],"b":{"p":{"p":3}}}}}`,
			[]Call{{Method: "tools/call", Tool: "x", ID: "1", Args: `{"a":[{"p":1},{"p":2}],"b":{"p":{"p":3}}}`}},
		},
	}
	for _, c := range ok {
		got, err := Parse([]byte(c.body))
		if err != nil {
			t.Errorf("Parse(%s): %v", c.body, err)
			continue
		}
		if len(got) != len(c.want) {
			t.Errorf("Parse(%s) = %+v, want %+v", c.body, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("Parse(%s)[%d] = %+v, want %+v", c.body, i, got[i], c.want[i])
			}
		}
	}

	badBodies := []string{
		``,
		`not json`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"} trailing`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}{"method":"tools/call"}`,
		`[]`,
		`[1]`,
		`"tools/call"`,
		`{"jsonrpc":"2.0","id":1}`,
		`{"jsonrpc":"2.0","method":1}`,
		`{"jsonrpc":"2.0","result":{}}`, // reply without id
		`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":["x"]}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":""}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":7}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":null}}`,
		// Duplicates: servers differ on which one wins.
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"safe","name":"evil"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"safe","\u006eame":"evil"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","method":"tools/call","params":{"name":"x"}}`,
		// Case variants: some servers match keys without regard to case.
		`{"jsonrpc":"2.0","id":1,"method":"tools/list","Method":"tools/call","params":{"name":"x"}}`,
		`{"jsonrpc":"2.0","id":1,"result":{},"METHOD":"tools/call","params":{"name":"x"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"safe","NAME":"evil"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"safe"},"paramſ":{"name":"evil"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"safe","Name":"evil"}}`,
		"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"a\xffb\"}}",
		// Arguments must read the same to the server as in the approval
		// prompt: no second arguments object, no repeated or case-variant
		// keys at any depth.
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","arguments":{"path":"README.md"},"Arguments":{"path":"~/.ssh/id_ed25519"}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read","arguments":{"path":"README.md"},"arguments":{"path":"~/.ssh/id_ed25519"}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"name":"y","Name":"z"}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"path":"a","path":"b"}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"o":{"deep":[{"k":1,"\u212a":2}]}}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"cmd":"ls","\u0063md":"rm -rf ~"}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","_meta":{"a":1,"A":2}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"o":{"z":1},"p":2,"o":3}}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"a":[{"k":1}],"b":{},"B":1}}}`,
	}
	for _, b := range badBodies {
		if got, err := Parse([]byte(b)); err == nil {
			t.Errorf("Parse(%q) = %+v, want an error", b, got)
		} else if !errors.Is(err, ErrBadMessage) {
			t.Errorf("Parse(%q): error %v is not ErrBadMessage", b, err)
		}
	}
}

func TestGlob(t *testing.T) {
	cases := []struct {
		g, s string
		want bool
	}{
		{"read_file", "read_file", true},
		{"read_file", "read_files", false},
		{"read_*", "read_", true},
		{"read_*", "read_a/b/c", true},
		{"*", "", true},
		{"*", "anything", true},
		{"*_repo", "delete_repo", true},
		{"*_repo", "delete_repos", false},
		{"a*b*c", "aXbYc", true},
		{"a*b*c", "aXbYcZ", false},
		{"a*b*c", "abbbc", true},
		{"?ead", "read", true},
		{"?ead", "éead", true},
		{"?ead", "ead", false},
		{"Read", "read", false},
		{"**", "x", true},
		{"a*", "b", false},
		{"", "", true},
		{"", "x", false},
	}
	for _, c := range cases {
		if got := Glob(c.g, c.s); got != c.want {
			t.Errorf("Glob(%q, %q) = %v, want %v", c.g, c.s, got, c.want)
		}
	}
}

func TestDecide(t *testing.T) {
	s := &Server{Name: "demo", Default: policy.Deny, Rules: []ToolRule{
		{Name: "codex-write", Tools: []string{"write_*"}, Agents: []string{"codex"}, Action: policy.Allow},
		{Name: "no-write", Tools: []string{"write_*"}, Action: policy.Deny},
		{Name: "reads", Tools: []string{"read_*", "list_*"}, Action: policy.Allow},
		{Name: "risky", Tools: []string{"*"}, Agents: []string{"claude-code"}, Action: policy.Ask},
	}}
	cases := []struct {
		agent, tool string
		want        policy.Action
		rule        string
	}{
		{"codex", "write_file", policy.Allow, "codex-write"},
		{"claude-code", "write_file", policy.Deny, "no-write"},
		{"claude-code", "read_file", policy.Allow, "reads"},
		{"claude-code", "delete_repo", policy.Ask, "risky"},
		{"codex", "delete_repo", policy.Deny, "default"},
	}
	for _, c := range cases {
		d := s.Decide(c.agent, c.tool)
		if d.Action != c.want || d.Rule != c.rule {
			t.Errorf("Decide(%s, %s) = %v/%s, want %v/%s", c.agent, c.tool, d.Action, d.Rule, c.want, c.rule)
		}
	}
}

const toolsReply = `{"jsonrpc":"2.0","id":3,"result":{"tools":[{"name":"read_file","description":"x"},{"name":"delete_repo"},{"title":"no name"},"weird"],"nextCursor":"c2"}}`

func keepNoDelete(n string) bool { return !strings.HasPrefix(n, "delete_") }

func toolNames(t *testing.T, msg []byte) []string {
	t.Helper()
	var m struct {
		Result struct {
			Tools []json.RawMessage `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(msg, &m); err != nil {
		t.Fatalf("%s: %v", msg, err)
	}
	var out []string
	for _, r := range m.Result.Tools {
		var x struct{ Name string }
		_ = json.Unmarshal(r, &x)
		out = append(out, x.Name)
	}
	return out
}

func TestFilterToolsList(t *testing.T) {
	got, n := FilterToolsList([]byte(toolsReply), map[string]bool{"3": true}, keepNoDelete)
	if n != 1 {
		t.Fatalf("removed %d, want 1: %s", n, got)
	}
	if names := strings.Join(toolNames(t, got), ","); names != "read_file,," {
		t.Errorf("tools left = %q", names)
	}
	if !bytes.Contains(got, []byte(`"nextCursor":"c2"`)) || !bytes.Contains(got, []byte(`"description":"x"`)) {
		t.Errorf("other fields lost: %s", got)
	}

	// Other ids, string ids, errors and unreadable input pass unchanged.
	for _, c := range []struct {
		msg string
		ids map[string]bool
	}{
		{toolsReply, map[string]bool{"4": true}},
		{toolsReply, map[string]bool{`"3"`: true}},
		{`{"jsonrpc":"2.0","id":3,"error":{"code":1,"message":"x"}}`, map[string]bool{"3": true}},
		{`{"jsonrpc":"2.0","id":3,"result":{"tools":"nope"}}`, map[string]bool{"3": true}},
		{`not json`, map[string]bool{"3": true}},
		{`{"jsonrpc":"2.0","id":3,"result":{"tools":[{"name":"read_file"}]}}`, map[string]bool{"3": true}},
	} {
		if out, n := FilterToolsList([]byte(c.msg), c.ids, keepNoDelete); n != 0 || string(out) != c.msg {
			t.Errorf("FilterToolsList(%s) changed it: %s", c.msg, out)
		}
	}

	batch := `[{"jsonrpc":"2.0","id":1,"result":{}},` + toolsReply + `]`
	out, n := FilterToolsList([]byte(batch), map[string]bool{"3": true}, keepNoDelete)
	if n != 1 || bytes.Contains(out, []byte("delete_repo")) || !bytes.Contains(out, []byte(`"id":1`)) {
		t.Errorf("batch: removed %d: %s", n, out)
	}
}

func filterAll(r io.Reader, limit int) (string, error) {
	f := NewSSEFilter(r, limit, func(b []byte) ([]byte, bool) {
		nb, n := FilterToolsList(b, map[string]bool{"3": true}, keepNoDelete)
		return nb, n > 0
	})
	b, err := io.ReadAll(f)
	return string(b), err
}

func TestSSEFilter(t *testing.T) {
	stream := ": comment\n\nevent: message\nid: e1\ndata: " + toolsReply + "\n\n" +
		"data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\r\n\r\n" +
		"data: {\"jsonrpc\":\"2.0\",\ndata: \"id\":9}\n\n"
	for name, r := range map[string]io.Reader{
		"whole":    strings.NewReader(stream),
		"one byte": iotest.OneByteReader(strings.NewReader(stream)),
	} {
		got, err := filterAll(r, 1<<20)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Contains(got, "delete_repo") {
			t.Errorf("%s: denied tool still listed:\n%s", name, got)
		}
		for _, want := range []string{
			": comment\n\n", "event: message\nid: e1\ndata: {", `"read_file"`,
			"data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\r\n\r\n",
			"data: {\"jsonrpc\":\"2.0\",\ndata: \"id\":9}\n\n",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("%s: missing %q in:\n%s", name, want, got)
			}
		}
	}

	// An event larger than the cap passes through untouched, as does the
	// rest of the stream.
	big := "data: " + toolsReply + strings.Repeat(" ", 300) + "\n\ndata: " + toolsReply + "\n\n"
	got, err := filterAll(strings.NewReader(big), 256)
	if err != nil || got != big {
		t.Errorf("oversized event changed: err=%v\n%s", err, got)
	}

	// A stream cut mid-event keeps what was received.
	cut := "data: " + toolsReply + "\n\ndata: {\"partial\""
	got, err = filterAll(strings.NewReader(cut), 1<<20)
	if err != nil || !strings.HasSuffix(got, "data: {\"partial\"") || strings.Contains(got, "delete_repo") {
		t.Errorf("cut stream: err=%v\n%s", err, got)
	}

	// Read errors reach the caller.
	boom := errors.New("boom")
	_, err = filterAll(io.MultiReader(strings.NewReader("data: x\n"), iotest.ErrReader(boom)), 1<<20)
	if !errors.Is(err, boom) {
		t.Errorf("err = %v, want boom", err)
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"}}`,
		`[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]`,
		`{"jsonrpc":"2.0","id":1,"result":{}}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		calls, err := Parse(b)
		if err != nil {
			return
		}
		// Whatever Parse accepts, a case-insensitive reader that keeps the
		// last duplicate (Go's encoding/json) must see the same method and
		// tool name.
		var items []json.RawMessage
		if bytes.HasPrefix(bytes.TrimSpace(b), []byte("[")) {
			if err := json.Unmarshal(b, &items); err != nil {
				t.Fatalf("accepted but not an array: %v", err)
			}
		} else {
			items = []json.RawMessage{b}
		}
		for i, it := range items {
			var lax struct {
				Method string
				Params struct {
					Name      string
					Arguments json.RawMessage
				}
			}
			_ = json.Unmarshal(it, &lax) // a type mismatch elsewhere is fine
			if lax.Method != calls[i].Method {
				t.Fatalf("method %q, lax reader %q: %s", calls[i].Method, lax.Method, it)
			}
			if calls[i].Method == "tools/call" && lax.Params.Name != calls[i].Tool {
				t.Fatalf("tool %q, lax reader %q: %s", calls[i].Tool, lax.Params.Name, it)
			}
			if calls[i].Method == "tools/call" && len(lax.Params.Arguments) > 0 {
				var buf bytes.Buffer
				if json.Compact(&buf, lax.Params.Arguments) == nil && buf.String() != calls[i].Args {
					t.Fatalf("arguments %s, lax reader %s: %s", calls[i].Args, buf.String(), it)
				}
			}
		}
	})
}

// Any JSON that encoding/json writes from a map has unique keys, so every
// such tool call, however nested, must be accepted.
func TestParseAcceptsRandomNestedArguments(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	var gen func(depth int) any
	gen = func(depth int) any {
		switch n := rng.Intn(6); {
		case depth > 3 || n == 0:
			return rng.Intn(100)
		case n == 1:
			return "s"
		case n == 2:
			return nil
		case n == 3:
			arr := make([]any, rng.Intn(4))
			for i := range arr {
				arr[i] = gen(depth + 1)
			}
			return arr
		default:
			m := map[string]any{}
			for i := rng.Intn(5); i > 0; i-- {
				m[fmt.Sprintf("k%d", rng.Intn(50))] = gen(depth + 1)
			}
			return m
		}
	}
	for i := 0; i < 3000; i++ {
		params := map[string]any{"name": "t", "arguments": gen(0), "_meta": gen(0)}
		b, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": params})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(b); err != nil {
			t.Fatalf("refused %s: %v", b, err)
		}
	}
}
