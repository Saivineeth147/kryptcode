// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"regexp"

	"github.com/Saivineeth147/kryptcode/internal/graphql"
	"github.com/Saivineeth147/kryptcode/internal/policy"
)

// GraphQLFile is one entry under graphql: in the YAML.
type GraphQLFile struct {
	Name          string   `yaml:"name"`
	Hosts         []string `yaml:"hosts"`
	Paths         []string `yaml:"paths"`
	Mutations     []string `yaml:"mutations"`
	DenyMutations []string `yaml:"deny_mutations"`
}

var gqlNameRe = regexp.MustCompile(`^[_A-Za-z][_0-9A-Za-z]*$`)

func parseGraphQL(list []GraphQLFile, c *Config, bad func(string, ...any)) {
	names := map[string]bool{}
	for i, f := range list {
		where := fmt.Sprintf("graphql[%d]", i)
		if !nameRe.MatchString(f.Name) {
			bad("%s: name %q must be lower case letters, digits, - or _", where, f.Name)
			continue
		}
		where = fmt.Sprintf("graphql %q", f.Name)
		if names[f.Name] {
			bad("%s: name used twice", where)
		}
		names[f.Name] = true
		g := graphql.Guard{Name: f.Name, Allow: map[string]bool{}, Deny: map[string]bool{}}
		if len(f.Hosts) == 0 {
			bad("%s: hosts is empty", where)
		}
		for _, h := range f.Hosts {
			hp, err := policy.ParseHostPattern(h)
			if err != nil {
				bad("%s: %v", where, err)
				continue
			}
			g.Hosts = append(g.Hosts, hp)
		}
		if len(f.Paths) == 0 {
			bad("%s: paths is empty; name the GraphQL endpoint, such as /graphql", where)
		}
		for _, p := range f.Paths {
			if err := policy.ValidatePathGlob(p); err != nil {
				bad("%s: %v", where, err)
			}
			g.Paths = append(g.Paths, p)
		}
		for _, m := range f.Mutations {
			switch {
			case m == "*":
				g.AllMutations = true
			case gqlNameRe.MatchString(m):
				g.Allow[m] = true
			default:
				bad("%s: mutations: %q is not a field name or *", where, m)
			}
		}
		for _, m := range f.DenyMutations {
			if !gqlNameRe.MatchString(m) {
				bad("%s: deny_mutations: %q is not a field name", where, m)
				continue
			}
			g.Deny[m] = true
		}
		if len(g.Deny) > 0 && !g.AllMutations {
			c.Warnings = append(c.Warnings, fmt.Sprintf("%s: deny_mutations has no effect without mutations: [\"*\"]; only the listed mutations are allowed", where))
		}
		c.GraphQL = append(c.GraphQL, g)
	}
}

// GraphQLFor returns the first GraphQL guard covering a request, or nil.
func (c *Config) GraphQLFor(host string, port int, path string) *graphql.Guard {
	for i := range c.GraphQL {
		if c.GraphQL[i].Covers(host, port, path) {
			return &c.GraphQL[i]
		}
	}
	return nil
}

// GraphQLOnHost reports whether any GraphQL guard is set for this host.
func (c *Config) GraphQLOnHost(host string, port int) bool {
	for i := range c.GraphQL {
		if c.GraphQL[i].OnHost(host, port) {
			return true
		}
	}
	return false
}
