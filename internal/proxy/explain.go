// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Saivineeth147/kryptcode/internal/audit"
	"github.com/Saivineeth147/kryptcode/internal/config"
	"github.com/Saivineeth147/kryptcode/internal/policy"
	"github.com/Saivineeth147/kryptcode/internal/secrets"
)

// Question is a request to explain. At most one of Tool and GraphQL is set.
type Question struct {
	Agent   string // empty: a request that names no agent
	Method  string
	URL     string
	Tool    string // an MCP tool to call at URL
	GraphQL string // a GraphQL document to send to URL
}

// Answer is what the gateway would do with a request, and why.
type Answer struct {
	Decision string // allow, ask or deny
	Reason   string // for deny: the reason the agent and the audit log get
	Detail   string // more about Reason, if there is any
	Agent    string
	Method   string
	Scheme   string
	Host     string
	Port     int

	// Host is what the host rules said; nil if the request was refused
	// before they were asked.
	HostRule *policy.Decision
	Misses   []policy.Miss
	// Server and ToolRule are set for a request to an MCP server; ToolRule
	// only when the question named a tool.
	Server   string
	ToolRule *policy.Decision
	// Guard is the GraphQL guard that reads this request, if there is one.
	Guard string

	Uses        []secrets.Use // empty for deny
	PlainHTTP   bool          // secrets stay out because the request is not HTTPS
	SelfCheck   bool          // KryptCode answers this host itself
	Placeholder []string      // secrets whose placeholder in the URL is not swapped
	Override    bool          // _method in the URL names a method with a stricter rule
}

// ErrQuestion is a question that does not describe a request.
var ErrQuestion = errors.New("bad question")

type questionError string

func (e questionError) Error() string        { return string(e) }
func (e questionError) Is(target error) bool { return target == ErrQuestion }

// Explain says what a gateway with this config would do with a request. It
// gives the request to the gateway's own handler, with a transport that
// sends nothing and an approver that says yes and remembers being asked, so
// its answers cannot drift from what the gateway does. It starts no
// listener, writes no log and gets no OAuth token.
func Explain(cfg *config.Config, q Question) (*Answer, error) {
	u, err := parseTarget(q.URL)
	if err != nil {
		return nil, err
	}
	ap := &recordingApprover{}
	var log bytes.Buffer
	s := New(Options{Config: cfg, Audit: audit.New(&log, cfg.Secrets.RedactString), Transport: noNetwork{}, Hooks: Hooks{Approver: ap}})
	defer s.stopNow()
	s.NoteListenAddr(cfg.Listen)

	a := &Answer{Method: q.Method, Scheme: u.Scheme, Host: u.Hostname()}
	deny := func(reason string) (*Answer, error) {
		a.Decision, a.Reason = "deny", reason
		return a, nil
	}

	r := &http.Request{
		Method: q.Method, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: http.Header{}, Body: http.NoBody, Host: u.Host,
	}
	if q.Agent != "" {
		r.Header.Set("Proxy-Authorization", basic(url.PathEscape(q.Agent), url.PathEscape(cfg.Agents[q.Agent].Token)))
	}
	agent, ok := s.identify(r)
	if !ok {
		a.Agent = q.Agent
		return deny("agent_auth_failed")
	}
	a.Agent = agent

	port := u.Port()
	if port == "" {
		port = strconv.Itoa(defaultPort(u.Scheme))
	}
	host, pn, err := policy.SplitHostPort(net.JoinHostPort(u.Hostname(), port), 0)
	if err != nil {
		return deny("bad_host")
	}
	a.Host, a.Port = host, pn
	tgt := target{scheme: u.Scheme, host: host, port: pn}
	r.Host = tgt.authority()

	// Clients turn a name and password in the URL into Basic auth, and keep
	// the fragment to themselves. The rest is parsed as a server reads it.
	if u.User != nil {
		pw, _ := u.User.Password()
		r.Header.Set("Authorization", basic(u.User.Username(), pw))
	}
	if r.URL, err = url.ParseRequestURI(u.RequestURI()); err != nil {
		return nil, questionError("the URL has a path that cannot be sent")
	}

	srv := cfg.MCPFor(host, pn)
	if srv != nil {
		a.Server = srv.Name
	}
	switch {
	case q.Tool != "" && srv == nil:
		return nil, questionError("no mcp entry in the config covers this host and port, so its tools are not checked; leave out --tool")
	case q.Tool != "":
		setBody(r, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": q.Tool, "arguments": map[string]any{}}})
	}
	path, clean := policy.CleanPath(r.URL.Path, r.URL.EscapedPath())
	if !clean {
		path = "/" // only used to pick a guard and to name a rule below
	}
	guard := cfg.GraphQLFor(host, pn, path)
	switch {
	case guard != nil && clean:
		a.Guard = guard.Name
		doc := q.GraphQL
		if doc == "" {
			// The guard refuses what it cannot read, so give it the plainest
			// query: the question is about the address, not about a mutation.
			doc = "{__typename}"
		}
		if q.Method != http.MethodGet {
			setBody(r, map[string]any{"query": doc})
		} else if q.GraphQL != "" || r.URL.RawQuery == "" {
			r.URL.RawQuery = strings.TrimPrefix(r.URL.RawQuery+"&"+url.Values{"query": {doc}}.Encode(), "&")
		}
	case q.GraphQL != "":
		return nil, questionError("no graphql entry in the config covers this host and path, so its mutations are not checked; leave out --graphql")
	}

	var asked policy.Request
	s.onHost = func(req policy.Request, d policy.Decision) {
		asked, a.HostRule = req, &d
		a.Misses = cfg.Policy.Misses(req, d.Index)
		a.Override = d != cfg.Policy.Decide(req)
	}
	s.onTool = func(_ string, d policy.Decision) { a.ToolRule = &d }

	if tgt.scheme == "https" {
		if reason := s.tunnelRefusal(agent, host, pn); reason != "" {
			if reason == "host_not_allowed" {
				// The refusal comes before the path is known. The rules would
				// refuse the request too; ask them, to name the rule.
				req := policy.Request{Agent: agent, Method: q.Method, Host: host, Port: pn, Path: path}
				s.onHost(req, cfg.Policy.Decide(req))
			}
			return deny(reason)
		}
	}
	s.handleRequest(&discard{h: http.Header{}}, r.WithContext(context.Background()), tgt, agent)

	var ev audit.Event
	if err := json.Unmarshal(log.Bytes(), &ev); err != nil {
		return nil, errors.New("the check gave no decision; please report this")
	}
	a.SelfCheck = ev.Kind == "doctor"
	if ev.Decision != "allow" {
		a.Detail = ev.Error
		a.Placeholder = ev.UnboundPlaceholders
		return deny(ev.Reason)
	}
	a.Decision = "allow"
	if ap.asked {
		a.Decision = "ask"
	}
	if a.SelfCheck {
		return a, nil
	}
	a.Placeholder = ev.UnboundPlaceholders
	a.PlainHTTP = !s.carriesSecrets(tgt)
	a.Uses = cfg.Secrets.Uses(agent, host, pn, asked.Path)
	for i := range a.Uses {
		// The OAuth broker never sends a token over plain HTTP.
		if u := &a.Uses[i]; len(u.In) > 0 && (a.PlainHTTP || u.OAuth && tgt.scheme != "https") {
			u.In, u.Headers, u.Not = nil, nil, []string{"http"}
		}
	}
	return a, nil
}

// parseTarget reads the URL of a question. Its errors never quote the URL,
// which could hold a key.
func parseTarget(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return nil, questionError("that is not a URL such as https://api.example.com/v1/items")
	}
	switch u.Scheme {
	case "http", "https":
	case "ws":
		u.Scheme = "http"
	case "wss":
		u.Scheme = "https"
	default:
		return nil, questionError("the URL must start with https:// or http://; KryptCode handles nothing else")
	}
	return u, nil
}

func basic(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func setBody(r *http.Request, v any) {
	b, _ := json.Marshal(v) // plain values; cannot fail
	r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(b)), int64(len(b))
	r.Header.Set("Content-Type", "application/json")
}

// noNetwork answers every request itself.
type noNetwork struct{}

func (noNetwork) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: http.StatusNoContent, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
}

// recordingApprover says yes, so that later checks run too.
type recordingApprover struct{ asked bool }

func (a *recordingApprover) Approve(context.Context, *RequestContext) (bool, error) {
	a.asked = true
	return true, nil
}

// discard is a response nobody reads.
type discard struct{ h http.Header }

func (d *discard) Header() http.Header         { return d.h }
func (d *discard) Write(p []byte) (int, error) { return len(p), nil }
func (d *discard) WriteHeader(int)             {}
