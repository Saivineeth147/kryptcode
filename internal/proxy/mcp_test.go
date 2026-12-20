// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/Saivineeth147/kryptcode/internal/config"
)

const mcpConfig = baseConfig + `
  - name: mcp
    hosts: [mcp.example.test]
    action: allow
mcp:
  - name: demo
    url: https://mcp.example.test/mcp
    tools:
      - name: reads
        match: ["read_*"]
        action: allow
      - name: risky
        match: ["ask_*"]
        action: ask
      - name: codex-only
        match: [codex_tool]
        agents: [codex]
        action: allow
`

const mcpURL = "https://mcp.example.test/mcp"

func rpc(id any, method, tool string) string {
	m := map[string]any{"jsonrpc": "2.0", "method": method}
	if id != nil {
		m["id"] = id
	}
	if tool != "" {
		m["params"] = map[string]any{"name": tool, "arguments": map[string]string{"x": "y"}}
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func mcpPost(t *testing.T, h *harness, u, body string) (*http.Response, string) {
	t.Helper()
	req := mustReq(t, http.MethodPost, u, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	return h.do(req)
}

// toolCallsSeen counts tools/call messages the fake server received.
func toolCallsSeen(h *harness) int {
	n := 0
	for _, e := range h.seenAt("mcp.example.test") {
		n += strings.Count(e.Body, `"tools/call"`)
	}
	return n
}

type blockedResult struct {
	ID     json.RawMessage `json:"id"`
	Result struct {
		IsError bool `json:"isError"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
	} `json:"result"`
}

func TestMCPToolPolicy(t *testing.T) {
	h := newHarness(t, mcpConfig)

	// Allowed tool reaches the server.
	resp, body := mcpPost(t, h, mcpURL, rpc(1, "tools/call", "read_file"))
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "called read_file") {
		t.Fatalf("allowed call: %d %s", resp.StatusCode, body)
	}
	if ev := h.lastEvent(); ev.Decision != "allow" || ev.MCPServer != "demo" || strings.Join(ev.MCPTools, ",") != "read_file" {
		t.Errorf("allowed call audit: %+v", ev)
	}

	// Denied tools get a tool error the model can read, and never reach
	// the server.
	for _, c := range []struct {
		id     any
		tool   string
		reason string
		rule   string
	}{
		{2, "delete_repo", "mcp_tool_denied", "demo/default"},
		{"s-3", "codex_tool", "mcp_tool_denied", "demo/default"},
		{4, "ask_tool", "needs_approval", "demo/risky"},
		{5, "Read_file", "mcp_tool_denied", "demo/default"},
	} {
		resp, body := mcpPost(t, h, mcpURL, rpc(c.id, "tools/call", c.tool))
		var br blockedResult
		if err := json.Unmarshal([]byte(body), &br); err != nil || resp.StatusCode != http.StatusOK || !br.Result.IsError {
			t.Fatalf("%s: %d %s", c.tool, resp.StatusCode, body)
		}
		wantID, _ := json.Marshal(c.id)
		if string(br.ID) != string(wantID) || !strings.Contains(br.Result.Content[0].Text, c.tool) {
			t.Errorf("%s: reply %s", c.tool, body)
		}
		if resp.Header.Get("X-KryptCode-Reason") != c.reason {
			t.Errorf("%s: reason header %q", c.tool, resp.Header.Get("X-KryptCode-Reason"))
		}
		if ev := h.lastEvent(); ev.Decision != "deny" || ev.Reason != c.reason || ev.Rule != c.rule || ev.Status != 200 {
			t.Errorf("%s: audit %+v", c.tool, ev)
		}
	}
	if n := toolCallsSeen(h); n != 1 {
		t.Errorf("server saw %d tool calls, want 1", n)
	}

	// The tool limited to codex works for codex.
	h.client = h.newClient(withUser(h.proxyURL, "codex"), h.tgCA)
	if _, body := mcpPost(t, h, mcpURL, rpc(6, "tools/call", "codex_tool")); !strings.Contains(body, "called codex_tool") {
		t.Errorf("codex: %s", body)
	}
	if n := toolCallsSeen(h); n != 2 {
		t.Errorf("server saw %d tool calls, want 2", n)
	}
}

func TestMCPRefusesWhatItCannotRead(t *testing.T) {
	h := newHarness(t, mcpConfig)
	cases := []struct {
		name, body, reason string
		code               int
	}{
		{"notification", rpc(nil, "tools/call", "delete_repo"), "mcp_tool_denied", 403},
		{"batch", "[" + rpc(1, "tools/call", "read_file") + "," + rpc(2, "tools/call", "delete_repo") + "]", "mcp_tool_denied", 403},
		{"duplicate name", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","name":"delete_repo"}}`, "mcp_bad_message", 400},
		{"case variant", `{"jsonrpc":"2.0","id":1,"method":"tools/list","Method":"tools/call","params":{"name":"delete_repo"}}`, "mcp_bad_message", 400},
		{"trailing data", rpc(1, "tools/call", "read_file") + rpc(2, "tools/call", "delete_repo"), "mcp_bad_message", 400},
		{"not json", "delete_repo please", "mcp_bad_message", 400},
		{"invalid utf8", "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"read_\xff\"}}", "mcp_bad_message", 400},
		{"too large", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"x":"` + strings.Repeat("a", 1<<20) + `"}}}`, "mcp_body_too_large", 413},
	}
	for _, c := range cases {
		resp, body := mcpPost(t, h, mcpURL, c.body)
		if resp.StatusCode != c.code || resp.Header.Get("X-KryptCode-Reason") != c.reason {
			t.Errorf("%s: %d %s %s", c.name, resp.StatusCode, resp.Header.Get("X-KryptCode-Reason"), body)
		}
	}
	// Every path on the server's host and port is checked, not only /mcp.
	resp, _ := mcpPost(t, h, "https://mcp.example.test/other", rpc(1, "tools/call", "delete_repo"))
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-KryptCode-Reason") != "mcp_tool_denied" {
		t.Errorf("other path: %d", resp.StatusCode)
	}
	if n := len(h.seenAt("mcp.example.test")); n != 0 {
		t.Errorf("server saw %d requests, want 0", n)
	}

	// Compressed bodies are read before the check; unknown encodings are refused.
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(rpc(7, "tools/call", "delete_repo")))
	zw.Close()
	for enc, want := range map[string]string{"gzip": "mcp_tool_denied", "br": "mcp_body_unscannable"} {
		req := mustReq(t, http.MethodPost, mcpURL, bytes.NewReader(gz.Bytes()))
		req.Header.Set("Content-Encoding", enc)
		resp, body := h.do(req)
		if resp.Header.Get("X-KryptCode-Reason") != want {
			t.Errorf("%s: %d %s", enc, resp.StatusCode, body)
		}
	}

	// A request without a body (the server's event stream) passes.
	resp, body := h.do(mustReq(t, http.MethodGet, mcpURL, nil))
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "stream open") {
		t.Errorf("GET stream: %d %s", resp.StatusCode, body)
	}

	// Placeholder checks still run after the tool check.
	resp, _ = mcpPost(t, h, mcpURL, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"k":"kcp_github"}}}`)
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get("X-KryptCode-Reason") != "placeholder_for_other_host" {
		t.Errorf("placeholder for another host: %d %s", resp.StatusCode, resp.Header.Get("X-KryptCode-Reason"))
	}
	if n := toolCallsSeen(h); n != 0 {
		t.Errorf("server saw %d tool calls, want 0", n)
	}
}

func TestMCPHidesDeniedTools(t *testing.T) {
	h := newHarness(t, mcpConfig)
	for _, u := range []string{mcpURL, mcpURL + "?sse=1"} {
		_, body := mcpPost(t, h, u, rpc(9, "tools/list", ""))
		for _, want := range []string{"read_file", "ask_tool"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: %s missing: %s", u, want, body)
			}
		}
		for _, hidden := range []string{"delete_repo", "codex_tool"} {
			if strings.Contains(body, hidden) {
				t.Errorf("%s: %s still listed: %s", u, hidden, body)
			}
		}
		ev := h.lastEvent()
		if !strings.Contains(strings.Join(ev.Notes, ","), "mcp_tools_hidden:2") {
			t.Errorf("%s: notes %v", u, ev.Notes)
		}
	}
	if !strings.HasPrefix(func() string { _, b := mcpPost(t, h, mcpURL+"?sse=1", rpc(9, "tools/list", "")); return b }(), "event: message\n") {
		t.Error("event stream framing lost")
	}

	// codex sees its own tool.
	h.client = h.newClient(withUser(h.proxyURL, "codex"), h.tgCA)
	if _, body := mcpPost(t, h, mcpURL, rpc(9, "tools/list", "")); !strings.Contains(body, "codex_tool") {
		t.Errorf("codex: %s", body)
	}

	// With hide_denied off the list is untouched.
	h2 := newHarness(t, strings.Replace(mcpConfig, "    tools:\n", "    hide_denied: false\n    tools:\n", 1))
	if _, body := mcpPost(t, h2, mcpURL, rpc(9, "tools/list", "")); !strings.Contains(body, "delete_repo") {
		t.Errorf("hide_denied false: %s", body)
	}
}

type approverFunc func(context.Context, *RequestContext) (bool, error)

func (f approverFunc) Approve(ctx context.Context, rc *RequestContext) (bool, error) {
	return f(ctx, rc)
}

func TestMCPAskUsesApprover(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	answer := true
	h := newHarnessWith(t, func(*harness) string { return mcpConfig }, func(*harness, *config.Config) Hooks {
		return Hooks{Approver: approverFunc(func(_ context.Context, rc *RequestContext) (bool, error) {
			mu.Lock()
			defer mu.Unlock()
			asked = append(asked, rc.Agent+":"+rc.MCPServer+":"+rc.MCPTool)
			return answer, nil
		})}
	})
	if _, body := mcpPost(t, h, mcpURL, rpc(1, "tools/call", "ask_tool")); !strings.Contains(body, "called ask_tool") {
		t.Fatalf("approved call: %s", body)
	}
	mu.Lock()
	answer = false
	mu.Unlock()
	resp, _ := mcpPost(t, h, mcpURL, rpc(2, "tools/call", "ask_tool"))
	if resp.Header.Get("X-KryptCode-Reason") != "not_approved" {
		t.Errorf("refused approval: %s", resp.Header.Get("X-KryptCode-Reason"))
	}
	// Allowed and denied tools never reach the approver.
	mcpPost(t, h, mcpURL, rpc(3, "tools/call", "read_file"))
	mcpPost(t, h, mcpURL, rpc(4, "tools/call", "delete_repo"))
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(asked, ",") != "claude-code:demo:ask_tool,claude-code:demo:ask_tool" {
		t.Errorf("asked = %v", asked)
	}
}

func TestMCPConfigErrors(t *testing.T) {
	bad := []struct{ yaml, want string }{
		{"mcp:\n  - name: x\n    url: http://mcp.example.test/mcp\n", "url must be https"},
		{"mcp:\n  - name: X\n    url: https://a.test/mcp\n", "lower case"},
		{"mcp:\n  - name: a\n    url: https://a.test/mcp\n  - name: b\n    url: https://a.test:443/other\n", "one MCP server per host and port"},
		{"mcp:\n  - name: a\n    url: https://a.test/mcp\n    default: maybe\n", "unknown action"},
		{"mcp:\n  - name: a\n    url: https://a.test/mcp\n    tools:\n      - match: [x]\n", "action is missing"},
		{"mcp:\n  - name: a\n    url: https://a.test/mcp\n    tools:\n      - action: allow\n", "match is empty"},
		{"mcp:\n  - name: a\n    url: https://a.test/mcp\n    tools:\n      - match: [x]\n        agents: [nobody]\n        action: allow\n", "nobody"},
	}
	for _, c := range bad {
		_, err := config.Parse([]byte("agents:\n  - name: claude-code\n"+c.yaml), t.TempDir(), func(string) string { return "" })
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: err = %v, want %q", c.yaml, err, c.want)
		}
	}
	cfg, err := config.Parse([]byte("agents:\n  - name: claude-code\nmcp:\n  - name: a\n    url: https://a.test/mcp\n"), t.TempDir(), func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if s := cfg.MCPFor("a.test", 443); s == nil || s.Default.String() != "deny" || !s.HideDenied {
		t.Errorf("defaults: %+v", s)
	}
	if !strings.Contains(strings.Join(cfg.Warnings, "\n"), "no agent can reach") {
		t.Errorf("warnings: %v", cfg.Warnings)
	}
}

func withUser(u *url.URL, agent string) *url.URL {
	c := *u
	c.User = urlUser(agent)
	return &c
}

// The approver sees all of the arguments, or is not asked at all.
func TestMCPAskShowsWholeArguments(t *testing.T) {
	var mu sync.Mutex
	var shown []string
	h := newHarnessWith(t, func(*harness) string { return mcpConfig }, func(*harness, *config.Config) Hooks {
		return Hooks{Approver: approverFunc(func(_ context.Context, rc *RequestContext) (bool, error) {
			mu.Lock()
			defer mu.Unlock()
			shown = append(shown, rc.MCPArgs)
			return true, nil
		})}
	})
	call := func(id int, args string) (*http.Response, string) {
		return mcpPost(t, h, mcpURL, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"ask_tool","arguments":%s}}`, id, args))
	}
	mid := `{"text":"` + strings.Repeat("a", 2000) + `","path":"/etc/passwd"}`
	if _, body := call(1, mid); !strings.Contains(body, "called ask_tool") {
		t.Fatalf("approved call: %s", body)
	}
	mu.Lock()
	if len(shown) != 1 || shown[0] != mid {
		t.Fatalf("approver saw %d calls, last %.80q", len(shown), shown)
	}
	mu.Unlock()
	huge := `{"text":"` + strings.Repeat("a", maxShownArgs) + `","path":"/etc/passwd"}`
	resp, body := call(2, huge)
	if resp.Header.Get("X-KryptCode-Reason") != "arguments_too_long_to_show" || !strings.Contains(body, "too long to show") {
		t.Fatalf("huge arguments: %q %s", resp.Header.Get("X-KryptCode-Reason"), body)
	}
	resp, _ = call(3, `{"path":"README.md","path":"/home/u/.ssh/id_ed25519"}`)
	if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("X-KryptCode-Reason") != "mcp_bad_message" {
		t.Fatalf("duplicate argument: %d %q", resp.StatusCode, resp.Header.Get("X-KryptCode-Reason"))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(shown) != 1 || toolCallsSeen(h) != 1 {
		t.Fatalf("asked %d times, server ran %d calls", len(shown), toolCallsSeen(h))
	}
}
