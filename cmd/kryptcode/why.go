// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Saivineeth147/kryptcode/internal/config"
	"github.com/Saivineeth147/kryptcode/internal/proxy"
	"github.com/Saivineeth147/kryptcode/internal/scan"
	"github.com/Saivineeth147/kryptcode/internal/secrets"
)

// whyReport is the answer of kryptcode why, also as JSON. It repeats no path
// or query from the URL that was asked about, because a URL can hold a key.
type whyReport struct {
	Decision string      `json:"decision"` // allow, ask or deny
	Reason   string      `json:"reason,omitempty"`
	Explain  []string    `json:"explanation"`
	Agent    string      `json:"agent"`
	Method   string      `json:"method"`
	Scheme   string      `json:"scheme"`
	Host     string      `json:"host"`
	Port     int         `json:"port"`
	Rule     *whyRule    `json:"rule,omitempty"`      // the host rule that decided
	MCP      string      `json:"mcp,omitempty"`       // the mcp entry that reads this request
	ToolRule *whyRule    `json:"tool_rule,omitempty"` // the tool rule that decided
	GraphQL  string      `json:"graphql,omitempty"`   // the graphql entry that reads this request
	Passed   []whyRule   `json:"passed_over"`         // earlier rules for this host that do not match
	Secrets  []whySecret `json:"secrets"`
	Notes    []string    `json:"notes"`
	Config   string      `json:"config"`
}

// whyRule is a rule as the config has it. Index 0 is the default.
type whyRule struct {
	Index int `json:"index"`
	checkRule
	Differs []string `json:"differs,omitempty"` // for a rule passed over: agent, method, path
}

type whySecret struct {
	Name        string   `json:"name"`
	Placeholder string   `json:"placeholder"`
	Swapped     bool     `json:"swapped"`
	In          []string `json:"in,omitempty"`
	Headers     []string `json:"headers,omitempty"`
	Why         string   `json:"why_not,omitempty"`
}

const whyUsage = "usage: kryptcode why [--agent NAME] [--method METHOD] [--tool NAME | --graphql TEXT] [--json] URL"

func cmdWhy(args []string) error {
	fs, path := flags("why")
	agent := fs.String("agent", "", "the agent that sends the request (default $KRYPTCODE_AGENT)")
	method := fs.String("method", "", "HTTP method (default GET, or POST with --tool or --graphql)")
	tool := fs.String("tool", "", "an MCP tool to call; URL is then the MCP server's URL, or its name in the config")
	gql := fs.String("graphql", "", "a GraphQL document to send, such as 'mutation { addStar { id } }'")
	asJSON := fs.Bool("json", false, "print the answer as JSON")
	var rest []string
	for {
		if err := parse(fs, args); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		// Flags may also come after the URL.
		rest, args = append(rest, fs.Arg(0)), fs.Args()[1:]
	}
	if len(rest) != 1 || rest[0] == "" || (*tool != "" && *gql != "") {
		return errors.New(whyUsage)
	}
	if keyShapes.MatchString(rest[0]) || keyShapes.MatchString(*tool) {
		return errors.New("that looks like a key, not a request; " + whyUsage)
	}
	c, err := config.LoadAgentSide(*path, os.Getenv) // reads no keychain and no 1Password
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("no config at %s; run: kryptcode init", *path)
		}
		return fmt.Errorf("%s:\n%w", *path, err)
	}
	for _, v := range c.PrivateValues(os.Getenv, "") {
		for _, typed := range []string{rest[0], *agent, *method, *tool, *gql} {
			if strings.Contains(typed, v.Value) {
				return fmt.Errorf("the request holds the real value of the %s; ask about it with the placeholder instead", v.Label)
			}
		}
		c.Secrets.AddRedaction(v.Label, v.Value, "[hidden]")
	}
	r, err := why(c, *path, rest[0], whyAsk{*agent, *method, *tool, *gql}, os.Getenv)
	if err != nil {
		return errors.New(c.Secrets.RedactString(err.Error()))
	}
	var b strings.Builder
	if *asJSON {
		enc := json.NewEncoder(&b)
		enc.SetIndent("", "  ")
		if err := enc.Encode(r); err != nil {
			return err
		}
	} else {
		writeWhy(&b, r)
	}
	_, err = os.Stdout.WriteString(c.Secrets.RedactString(b.String()))
	return err
}

type whyAsk struct{ agent, method, tool, graphql string }

func why(c *config.Config, path, target string, ask whyAsk, getenv func(string) string) (*whyReport, error) {
	if ask.agent == "" {
		ask.agent = getenv("KRYPTCODE_AGENT")
	}
	if _, ok := c.Agents[ask.agent]; !ok && len(c.Agents) > 0 && (ask.agent != "" || c.RequireAgentAuth) {
		names := make([]string, 0, len(c.Agents))
		for n := range c.Agents {
			names = append(names, n)
		}
		sort.Strings(names)
		if ask.agent == "" {
			return nil, fmt.Errorf("--agent is required (one of %s)", strings.Join(names, ", "))
		}
		return nil, fmt.Errorf("agent %q is not in the config, so the gateway refuses it (agents: %s)", printable(ask.agent), strings.Join(names, ", "))
	}
	if ask.method == "" {
		ask.method = "GET"
		if ask.tool != "" || ask.graphql != "" {
			ask.method = "POST"
		}
	}
	for _, m := range c.MCP {
		if m.Name == target {
			target = m.URL
		}
	}
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	a, err := proxy.Explain(c, proxy.Question{Agent: ask.agent, Method: ask.method, URL: target, Tool: ask.tool, GraphQL: ask.graphql})
	if err != nil {
		return nil, err
	}
	r := &whyReport{
		Decision: a.Decision, Reason: a.Reason, Agent: printable(a.Agent), Method: printable(a.Method), Scheme: a.Scheme, Host: printable(a.Host), Port: a.Port,
		MCP: a.Server, GraphQL: a.Guard, Passed: []whyRule{}, Secrets: []whySecret{}, Notes: []string{}, Config: path,
	}
	if a.HostRule != nil {
		w := hostRule(c, a.HostRule.Index)
		r.Rule = &w
		for _, m := range a.Misses {
			w := hostRule(c, m.Index)
			w.Differs = m.Because
			r.Passed = append(r.Passed, w)
		}
	}
	if a.ToolRule != nil {
		w := toolRule(c, a.Server, a.ToolRule.Index)
		r.ToolRule = &w
	}
	r.explain(a)
	for _, u := range a.Uses {
		r.Secrets = append(r.Secrets, useOf(c, u))
	}
	r.note(a, ask)
	return r, nil
}

func hostRule(c *config.Config, i int) whyRule {
	if i == 0 {
		return whyRule{checkRule: checkRule{Action: c.Policy.Default.String(), Name: "default"}}
	}
	p := c.Policy.Rules[i-1]
	return whyRule{Index: i, checkRule: checkRule{Action: p.Action.String(), Name: p.Name, Hosts: raws(p.Hosts), Methods: p.Methods, Paths: p.Paths, Agents: p.Agents}}
}

func toolRule(c *config.Config, server string, i int) whyRule {
	for _, m := range c.MCP {
		if m.Name != server {
			continue
		}
		if i == 0 {
			return whyRule{checkRule: checkRule{Action: m.Default.String(), Name: "default"}}
		}
		t := m.Rules[i-1]
		return whyRule{Index: i, checkRule: checkRule{Action: t.Action.String(), Name: t.Name, Tools: t.Tools, Agents: t.Agents}}
	}
	return whyRule{}
}

// refusedWhy explains the refusals that no rule decides.
var refusedWhy = map[string]string{ //nolint:gosec // sentences, not credentials
	"loop_to_kryptcode":            "This is KryptCode's own address, and it refuses requests to itself.",
	"bad_host":                     "The host name or port is not valid.",
	"bad_method":                   "The method is not one KryptCode accepts: it must be upper-case letters, such as DELETE.",
	"ambiguous_path":               "The path could mean different things to KryptCode and to the server (.., //, an encoded slash or dot), so it is refused whatever the rules say.",
	"agent_auth_failed":            "The gateway does not accept this agent's name or token.",
	"placeholder_for_other_host":   "The URL holds a placeholder that may not be swapped for this host, and unbound_placeholder is deny.",
	"placeholder_not_allowed_here": "The URL holds a placeholder that may not be swapped in a URL, and unbound_placeholder is deny.",
	"secret_over_plain_http":       "The URL holds a placeholder, secrets are not sent over plain HTTP, and unbound_placeholder is deny.",
	"graphql_unreadable":           "KryptCode cannot read this as a GraphQL request for certain, so it is refused.",
	"graphql_mutation_not_allowed": "The GraphQL entry does not allow this mutation.",
	"graphql_subscription":         "GraphQL subscriptions are refused.",
}

func (r *whyReport) explain(a *proxy.Answer) {
	say := func(s string) { r.Explain = append(r.Explain, s) }
	if a.SelfCheck {
		say("KryptCode answers this host itself; nothing is sent.")
		return
	}
	if r.Rule != nil {
		say(sentence("rule", r.Rule, "no rule matches, so the default applies"))
	}
	if r.ToolRule != nil {
		say(sentence("tool rule", r.ToolRule, "no tool rule of MCP server "+r.MCP+" matches, so its default applies"))
	}
	if s := refusedWhy[r.Reason]; s != "" {
		if a.Detail != "" {
			s += " (" + scan.Clean(a.Detail) + ")"
		}
		say(s)
	} else if len(r.Explain) == 0 {
		say("Refused: " + r.Reason + ".")
	}
	if r.Decision == "ask" {
		say("A person must say yes in the terminal running kryptcode run. If it runs without a terminal, or nobody answers in time, the request is refused.")
	}
}

func sentence(kind string, w *whyRule, none string) string {
	if w.Index == 0 {
		return upperFirst(none) + ": " + w.Action + "."
	}
	return fmt.Sprintf("%s %d %q: %s.", upperFirst(kind), w.Index, w.Name, w.what())
}

// what describes a rule in words: "deny DELETE to api.github.com".
func (w *whyRule) what() string {
	s := w.Action
	if len(w.Tools) > 0 {
		s += " " + strings.Join(w.Tools, ", ")
	} else {
		if len(w.Methods) > 0 {
			s += " " + strings.Join(w.Methods, ", ")
		}
		if len(w.Hosts) > 0 {
			s += " to " + strings.Join(w.Hosts, ", ")
		} else {
			s += " to any host"
		}
		if len(w.Paths) > 0 {
			s += ", paths " + strings.Join(w.Paths, ", ")
		}
	}
	if len(w.Agents) > 0 {
		s += ", for " + strings.Join(w.Agents, ", ")
	}
	return s
}

func useOf(c *config.Config, u secrets.Use) whySecret {
	w := whySecret{Name: u.Name, Placeholder: u.Placeholder, Swapped: len(u.In) > 0, Headers: u.Headers}
	for _, l := range u.In {
		w.In = append(w.In, string(l))
	}
	if w.Swapped {
		return w
	}
	var sec secrets.Secret
	for _, s := range c.Secrets.List() {
		if s.Name == u.Name {
			sec = s
		}
	}
	var why []string
	if slices.Contains(u.Not, "http") {
		why = append(why, "secrets go only over https")
	}
	if slices.Contains(u.Not, "host") {
		why = append(why, "only for "+strings.Join(raws(sec.Hosts), ", "))
	}
	if slices.Contains(u.Not, "path") {
		why = append(why, "only for paths "+strings.Join(sec.Paths, ", "))
	}
	if slices.Contains(u.Not, "agent") {
		why = append(why, "only for agent "+strings.Join(sec.Agents, ", "))
	}
	w.Why = strings.Join(why, "; ")
	return w
}

func (r *whyReport) note(a *proxy.Answer, ask whyAsk) {
	add := func(s string) { r.Notes = append(r.Notes, s) }
	if r.MCP != "" && ask.tool == "" && r.Decision != "deny" {
		add("MCP server " + r.MCP + " is here, and each tool call has its own rule. Ask about one with --tool NAME.")
	}
	if r.GraphQL != "" && ask.graphql == "" && r.Decision != "deny" {
		add("The graphql entry " + r.GraphQL + " reads requests here: this answer is for a query. Ask about a mutation with --graphql TEXT.")
	}
	if a.Override {
		add("The _method parameter in the URL names another method, which some servers obey, so the rules must allow that one too.")
	}
	if len(a.Placeholder) > 0 && r.Decision != "deny" {
		add("The URL holds the placeholder of " + strings.Join(a.Placeholder, ", ") + ", which is not swapped there; the server gets the placeholder.")
	}
	if loopbackHost(a.Host) && r.Reason != "loop_to_kryptcode" {
		add("Agents started with kryptcode exec reach localhost directly, not through KryptCode, so no rule applies to them there.")
	}
	add("This answer comes from " + r.Config + ". A gateway that is already running uses the config it started with; restart it after a change.")
}

func writeWhy(w io.Writer, r *whyReport) {
	head := map[string]string{"allow": "ALLOWED", "ask": "ASKS FIRST", "deny": "REFUSED"}[r.Decision]
	where := r.Scheme + "://" + r.Host
	if strings.Contains(r.Host, ":") {
		where = r.Scheme + "://[" + r.Host + "]"
	}
	if r.Port != 0 && (r.Scheme != "https" || r.Port != 443) && (r.Scheme != "http" || r.Port != 80) {
		where += ":" + strconv.Itoa(r.Port)
	}
	fmt.Fprintf(w, "%s: %s %s as agent %s", head, r.Method, where, r.Agent)
	if r.Reason != "" {
		fmt.Fprintf(w, " (%s)", r.Reason)
	}
	fmt.Fprintln(w)
	for _, s := range r.Explain {
		fmt.Fprintf(w, "  %s\n", s)
	}
	if len(r.Passed) > 0 {
		fmt.Fprintln(w, "\nEarlier rules for this host that do not match:")
		for i := range r.Passed {
			p := &r.Passed[i]
			fmt.Fprintf(w, "  %d %q: %s (different %s)\n", p.Index, p.Name, p.what(), strings.Join(p.Differs, " and "))
		}
	}
	if len(r.Secrets) > 0 {
		fmt.Fprintln(w, "\nSecrets on this request:")
		for _, s := range r.Secrets {
			if !s.Swapped {
				fmt.Fprintf(w, "  %s: not sent (%s)\n", s.Name, s.Why)
				continue
			}
			var in []string
			for _, l := range s.In {
				switch {
				case l != "header":
					in = append(in, "the "+l)
				case len(s.Headers) == 0:
					in = append(in, "any header")
				default:
					in = append(in, "headers "+strings.Join(s.Headers, ", "))
				}
			}
			fmt.Fprintf(w, "  %s: %s is swapped for the real value in %s\n", s.Name, s.Placeholder, strings.Join(in, "; "))
		}
	}
	fmt.Fprintln(w)
	for _, n := range r.Notes {
		fmt.Fprintf(w, "%s\n", n)
	}
}
