// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/Saivineeth147/kryptcode/internal/mcp"
	"github.com/Saivineeth147/kryptcode/internal/policy"
)

// MCPFile is one entry under mcp: in the YAML.
type MCPFile struct {
	Name       string `yaml:"name"`
	URL        string `yaml:"url"`
	Default    string `yaml:"default"`
	HideDenied *bool  `yaml:"hide_denied"`
	Tools      []struct {
		Name   string   `yaml:"name"`
		Match  []string `yaml:"match"`
		Agents []string `yaml:"agents"`
		Action string   `yaml:"action"`
	} `yaml:"tools"`
}

func parseMCP(list []MCPFile, c *Config, bad func(string, ...any), checkAgents func(string, []string)) {
	names := map[string]bool{}
	origins := map[string]string{}
	for i, f := range list {
		where := fmt.Sprintf("mcp[%d]", i)
		if !nameRe.MatchString(f.Name) {
			bad("%s: name %q must be lower case letters, digits, - or _", where, f.Name)
			continue
		}
		where = fmt.Sprintf("mcp %q", f.Name)
		if names[f.Name] {
			bad("%s: name used twice", where)
		}
		names[f.Name] = true
		s := mcp.Server{Name: f.Name, URL: f.URL, Default: policy.Deny, HideDenied: true}
		if f.HideDenied != nil {
			s.HideDenied = *f.HideDenied
		}
		if !endpointOK(f.URL) {
			bad("%s: url must be https (or http on localhost)", where)
			continue
		}
		u, _ := url.Parse(f.URL) // checked by endpointOK
		host, err := policy.NormalizeHost(u.Hostname())
		if err != nil {
			bad("%s: %v", where, err)
			continue
		}
		port := 443
		if u.Scheme == "http" {
			port = 80
		}
		if p := u.Port(); p != "" {
			if port, err = strconv.Atoi(p); err != nil || port < 1 || port > 65535 {
				bad("%s: bad port in url", where)
				continue
			}
		}
		s.Host, s.Port = host, port
		origin := host + ":" + strconv.Itoa(port)
		if other, dup := origins[origin]; dup {
			bad("%s: %s is already used by mcp %q; one MCP server per host and port", where, origin, other)
		}
		origins[origin] = f.Name
		if f.Default != "" {
			if s.Default, err = policy.ParseAction(f.Default); err != nil {
				bad("%s: default: %v", where, err)
			}
		}
		for j, t := range f.Tools {
			tw := fmt.Sprintf("%s tools[%d]", where, j)
			r := mcp.ToolRule{Name: t.Name, Agents: t.Agents}
			if r.Name == "" {
				r.Name = fmt.Sprintf("%s-tool-%d", f.Name, j+1)
			}
			if t.Action == "" {
				bad("%s: action is missing (allow, deny or ask)", tw)
			} else if r.Action, err = policy.ParseAction(t.Action); err != nil {
				bad("%s: %v", tw, err)
			}
			if len(t.Match) == 0 {
				bad("%s: match is empty; list tool names or globs", tw)
			}
			for _, g := range t.Match {
				if strings.TrimSpace(g) == "" {
					bad("%s: empty tool name", tw)
					continue
				}
				r.Tools = append(r.Tools, g)
			}
			checkAgents(tw, t.Agents)
			s.Rules = append(s.Rules, r)
		}
		if c.Policy != nil && !c.Policy.HostReachable("", host, port) && !reachableForSomeAgent(c, host, port) {
			c.Warnings = append(c.Warnings, fmt.Sprintf("%s: no rule allows %s, so no agent can reach this server", where, origin))
		}
		if localhost(u.Hostname()) {
			c.Warnings = append(c.Warnings, fmt.Sprintf("%s: agents talk to localhost directly, not through KryptCode, so these tool rules do not apply to them", where))
		}
		c.MCP = append(c.MCP, s)
	}
}

func reachableForSomeAgent(c *Config, host string, port int) bool {
	for name := range c.Agents {
		if c.Policy.HostReachable(name, host, port) {
			return true
		}
	}
	return false
}

// MCPFor returns the MCP server at host:port, if one is configured.
func (c *Config) MCPFor(host string, port int) *mcp.Server {
	for i := range c.MCP {
		if c.MCP[i].Host == host && c.MCP[i].Port == port {
			return &c.MCP[i]
		}
	}
	return nil
}
