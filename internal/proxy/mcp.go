// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/audit"
	"github.com/Saivineeth147/kryptcode/internal/mcp"
	"github.com/Saivineeth147/kryptcode/internal/policy"
)

// maxSSEEvent caps one server-sent event read while hiding tools. Larger
// events pass through unchanged; the call check still blocks the tools.
const maxSSEEvent = 2 << 20

// mcpCheck reads the body of a request to an MCP server and applies tool
// policy. It runs before placeholders are swapped, so it only ever sees
// what the agent sent. It returns the ids of tools/list requests whose
// replies should be filtered, and false if it has already answered.
func (s *Server) mcpCheck(w http.ResponseWriter, r *http.Request, rc *RequestContext, srv *mcp.Server) (map[string]bool, bool) {
	ev := rc.Event
	ev.MCPServer = srv.Name
	if r.Body == nil || r.Body == http.NoBody {
		return nil, true
	}
	limit := s.cfg.MaxBufferedBody
	buf, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	_ = r.Body.Close() // read in full, or about to be refused
	if err != nil {
		s.deny(w, ev, http.StatusBadRequest, "body_read_error", ev.Rule)
		return nil, false
	}
	if int64(len(buf)) > limit {
		s.deny(w, ev, http.StatusRequestEntityTooLarge, "mcp_body_too_large", ev.Rule)
		return nil, false
	}
	r.Body = io.NopCloser(bytes.NewReader(buf))
	r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(buf)), nil }
	r.ContentLength = int64(len(buf))
	r.TransferEncoding = nil
	r.Header.Del("Content-Length")
	if len(buf) == 0 {
		return nil, true
	}
	enc := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
	plain, ok := decodeBody(enc, buf, limit)
	if !ok {
		s.deny(w, ev, http.StatusUnsupportedMediaType, "mcp_body_unscannable", ev.Rule)
		return nil, false
	}
	calls, err := mcp.Parse(plain)
	if err != nil {
		ev.Error = s.cfg.Secrets.RedactString(err.Error())
		s.deny(w, ev, http.StatusBadRequest, "mcp_bad_message", ev.Rule)
		return nil, false
	}
	var lists map[string]bool
	for _, c := range calls {
		if c.Method == "tools/list" && c.ID != "" && srv.HideDenied {
			if lists == nil {
				lists = map[string]bool{}
			}
			lists[c.ID] = true
		}
		if c.Method != "tools/call" {
			continue
		}
		ev.MCPTools = append(ev.MCPTools, s.cfg.Secrets.RedactString(clip(c.Tool, 128)))
		d := srv.Decide(rc.Agent, c.Tool)
		if s.onTool != nil {
			s.onTool(srv.Name, d)
		}
		reason := "mcp_tool_denied"
		switch d.Action {
		case policy.Allow:
			continue
		case policy.Ask:
			reason = "needs_approval"
			if s.hooks.Approver != nil && len(c.Args) > maxShownArgs {
				// A cut prompt would ask for a yes to arguments nobody saw.
				reason = "arguments_too_long_to_show"
			} else if s.hooks.Approver != nil {
				rc.MCPServer, rc.MCPTool = srv.Name, c.Tool
				rc.MCPArgs = s.cfg.Secrets.RedactString(c.Args)
				actx, done := s.approvalContext(r)
				okd, err := s.hooks.Approver.Approve(actx, rc)
				done()
				if err == nil && okd {
					continue
				}
				reason = "not_approved"
				if s.stop.Err() != nil {
					reason = "shutting_down"
				}
			}
		}
		s.mcpDeny(w, ev, len(calls) == 1, c, reason, srv.Name+"/"+d.Rule)
		return nil, false
	}
	return lists, true
}

// mcpDeny refuses a tool call. A single call with an id gets a tool
// result marked as an error, which agents show to the model, so it can
// explain the block instead of failing. Anything else gets a 403.
func (s *Server) mcpDeny(w http.ResponseWriter, ev *audit.Event, single bool, c mcp.Call, reason, rule string) {
	if !single || c.ID == "" {
		s.deny(w, ev, http.StatusForbidden, reason, rule)
		return
	}
	why := map[string]string{
		"mcp_tool_denied":            "is not allowed by the KryptCode policy",
		"needs_approval":             "needs approval, and no approver is running",
		"not_approved":               "was not approved",
		"arguments_too_long_to_show": "has arguments too long to show for approval",
		"shutting_down":              "was not approved before KryptCode stopped",
	}[reason]
	if why == "" {
		why = "was refused (" + reason + ")"
	}
	text := fmt.Sprintf("KryptCode blocked this call: tool %q %s. Ask the user to change the policy if this tool is needed.", clip(c.Tool, 128), why)
	body, _ := json.Marshal(map[string]any{ // plain values; cannot fail
		"jsonrpc": "2.0",
		"id":      json.RawMessage(c.ID),
		"result": map[string]any{
			"content": []map[string]string{{"type": "text", "text": text}},
			"isError": true,
		},
	})
	ev.Decision, ev.Reason, ev.Rule, ev.Status = "deny", reason, rule, http.StatusOK
	ev.DurationMS = time.Since(ev.Time).Milliseconds()
	s.audit.Log(*ev)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-KryptCode-Decision", "deny")
	w.Header().Set("X-KryptCode-Reason", reason)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body) // the agent may be gone; nothing else to do
}

// mcpHide filters tools the agent may not call out of tools/list replies.
// It returns a counter of hidden tools, read once the body is done.
func mcpHide(resp *http.Response, srv *mcp.Server, agent string, ids map[string]bool, limit int64) (*int, error) {
	hidden := new(int)
	keep := func(name string) bool { return srv.Decide(agent, name).Action != policy.Deny }
	f := func(b []byte) ([]byte, bool) {
		nb, n := mcp.FilterToolsList(b, ids, keep)
		*hidden += n
		return nb, n > 0
	}
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")) // unparsable means no filtering
	switch ct {
	case "application/json":
		buf, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err != nil {
			return hidden, err
		}
		if int64(len(buf)) > limit {
			resp.Body = readCloser{io.MultiReader(bytes.NewReader(buf), resp.Body), resp.Body}
			return hidden, nil
		}
		nb, _ := f(buf)
		resp.Body = readCloser{bytes.NewReader(nb), resp.Body}
		resp.ContentLength = int64(len(nb))
		resp.Header.Set("Content-Length", strconv.Itoa(len(nb)))
	case "text/event-stream":
		resp.Body = readCloser{mcp.NewSSEFilter(resp.Body, int(min(limit, maxSSEEvent)), f), resp.Body}
		resp.ContentLength = -1
		resp.Header.Del("Content-Length")
	}
	return hidden, nil
}

// maxShownArgs is the most argument text an approval prompt shows. Calls
// with more are refused rather than approved on a part of what they do.
const maxShownArgs = 16 << 10

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
