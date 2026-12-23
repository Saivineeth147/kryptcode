// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Package config reads and checks kryptcode.yaml.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Saivineeth147/kryptcode/internal/fsutil"
	"github.com/Saivineeth147/kryptcode/internal/graphql"
	"github.com/Saivineeth147/kryptcode/internal/mcp"
	"github.com/Saivineeth147/kryptcode/internal/policy"
	"github.com/Saivineeth147/kryptcode/internal/secrets"
)

// File is the YAML layout.
type File struct {
	Listen                 string        `yaml:"listen"`
	Home                   string        `yaml:"home"`
	AuditLog               string        `yaml:"audit_log"`
	Default                string        `yaml:"default"`
	RequireAgentAuth       bool          `yaml:"require_agent_auth"`
	MaxBufferedBodyMB      int           `yaml:"max_buffered_body_mb"`
	UnboundPlaceholder     string        `yaml:"unbound_placeholder"`
	SecretsOverPlainHTTP   bool          `yaml:"secrets_over_plain_http"`
	AllowNonLoopbackListen bool          `yaml:"allow_non_loopback_listen"`
	UpstreamProxy          string        `yaml:"upstream_proxy"`
	Agents                 []AgentFile   `yaml:"agents"`
	Secrets                []SecretFile  `yaml:"secrets"`
	Rules                  []RuleFile    `yaml:"rules"`
	OAuth                  []OAuthFile   `yaml:"oauth"`
	MCP                    []MCPFile     `yaml:"mcp"`
	GraphQL                []GraphQLFile `yaml:"graphql"`
}

// AgentFile is one entry under agents: in the YAML.
type AgentFile struct {
	Name      string `yaml:"name"`
	TokenEnv  string `yaml:"token_env"`
	TokenFile string `yaml:"token_file"`
}

// SecretFile is one entry under secrets: in the YAML.
type SecretFile struct {
	Name        string   `yaml:"name"`
	Placeholder string   `yaml:"placeholder"`
	FromEnv     string   `yaml:"from_env"`
	FromFile    string   `yaml:"from_file"`
	Value       string   `yaml:"value"`
	Hosts       []string `yaml:"hosts"`
	Agents      []string `yaml:"agents"`
	ExportAs    []string `yaml:"export_as"`
	In          []string `yaml:"in"`
	Headers     []string `yaml:"headers"`
	Paths       []string `yaml:"paths"`
}

// RuleFile is one entry under rules: in the YAML.
type RuleFile struct {
	Name    string   `yaml:"name"`
	Hosts   []string `yaml:"hosts"`
	Paths   []string `yaml:"paths"`
	Methods []string `yaml:"methods"`
	Agents  []string `yaml:"agents"`
	Action  string   `yaml:"action"`
}

// Agent is a resolved agent identity.
type Agent struct {
	Name  string
	Token string // empty = no token needed
}

// Config is the checked, ready-to-use configuration.
type Config struct {
	Path                 string
	Listen               string
	Home                 string
	AuditLog             string
	RequireAgentAuth     bool
	MaxBufferedBody      int64
	DenyUnbound          bool
	SecretsOverPlainHTTP bool
	UpstreamProxy        *url.URL
	Agents               map[string]Agent
	Policy               *policy.Policy
	Secrets              *secrets.Store
	OAuth                []OAuthConn
	MCP                  []mcp.Server
	GraphQL              []graphql.Guard
	// PrivateEnv names environment variables that hold credentials for
	// KryptCode itself (secrets, agent tokens, OAuth client secrets), which
	// agents must not inherit.
	PrivateEnv []string
	Warnings   []string
	// PrivateFiles are the files that from_file and token_file name.
	PrivateFiles []string

	// secretFiles are the from_file secrets, by name, so that an agent-side
	// load can still find copies of their values (see PrivateValues).
	secretFiles map[string]string

	// agentSide: loaded for an agent's environment, without real secrets.
	agentSide bool
}

var (
	nameRe        = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	placeholderRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{5,128}$`)
	methodRe      = regexp.MustCompile(`^[A-Z]{1,20}$`)
	envNameRe     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	headerRe      = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
)

// MinSecretLen is the shortest secret accepted. Shorter values would make
// redaction of responses and logs hit ordinary text.
const MinSecretLen = 8

// Load reads and checks a config file. Environment lookups go through
// getenv so tests can control them.
func Load(path string, getenv func(string) string) (*Config, error) {
	return load(path, getenv, false)
}

// LoadAgentSide reads a config to set up an agent's environment. It does
// not read secret values or OAuth client credentials: the agent's shell
// should not hold them, and the agent only needs placeholders.
func LoadAgentSide(path string, getenv func(string) string) (*Config, error) {
	return load(path, getenv, true)
}

func load(path string, getenv func(string) string, agentSide bool) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := parse(b, filepath.Dir(path), getenv, agentSide)
	if c != nil {
		c.Path = path
	}
	return c, err
}

// AuditLogPath returns where the config at path puts the audit log. It
// decodes only the two settings that decide it, so it works, and touches no
// credential, even when the rest of the config is invalid.
func AuditLogPath(path string, getenv func(string) string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var f struct {
		Home     string `yaml:"home"`
		AuditLog string `yaml:"audit_log"`
	}
	if err := yaml.Unmarshal(b, &f); err != nil {
		// The YAML error can quote the file, which may hold a value.
		return "", errors.New("the config is not valid YAML; run: kryptcode check")
	}
	_, logPath := homeAndLog(f.Home, f.AuditLog, filepath.Dir(path), getenv)
	return logPath, nil
}

func homeAndLog(home, auditLog, baseDir string, getenv func(string) string) (homeDir, logPath string) {
	if home == "" {
		home = "~/.kryptcode"
	}
	homeDir = expand(home, baseDir, getenv)
	if auditLog == "" {
		return homeDir, filepath.Join(homeDir, "audit.jsonl")
	}
	return homeDir, expand(auditLog, baseDir, getenv)
}

// Parse checks config bytes. baseDir resolves relative file paths.
func Parse(b []byte, baseDir string, getenv func(string) string) (*Config, error) {
	return parse(b, baseDir, getenv, false)
}

func parse(b []byte, baseDir string, getenv func(string) string, agentSide bool) (*Config, error) {
	var f File
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("config is empty")
		}
		return nil, fmt.Errorf("config: %w", err)
	}
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	c := &Config{Agents: map[string]Agent{}, agentSide: agentSide}

	c.Home, c.AuditLog = homeAndLog(f.Home, f.AuditLog, baseDir, getenv)

	c.Listen = f.Listen
	if c.Listen == "" {
		c.Listen = "127.0.0.1:8787"
	}
	if h, _, err := net.SplitHostPort(c.Listen); err != nil {
		bad("listen %q: %v", c.Listen, err)
	} else if !f.AllowNonLoopbackListen {
		ip, err := netip.ParseAddr(h)
		if h != "localhost" && (err != nil || !ip.IsLoopback()) {
			bad("listen %q is not a loopback address; anyone who can reach it could use your secrets. Set allow_non_loopback_listen: true only if you mean it", c.Listen)
		}
	}

	def := f.Default
	if def == "" {
		def = "deny"
	}
	defAction, err := policy.ParseAction(def)
	if err != nil {
		bad("default: %v", err)
	}

	c.RequireAgentAuth = f.RequireAgentAuth
	if f.MaxBufferedBodyMB < 0 {
		bad("max_buffered_body_mb must be 0 or more")
	}
	c.MaxBufferedBody = 16 << 20
	if f.MaxBufferedBodyMB > 0 {
		c.MaxBufferedBody = int64(f.MaxBufferedBodyMB) << 20
	}
	// A placeholder where it may not be swapped is passed on unchanged by
	// default: it is worthless, and agents routinely carry placeholders in
	// their conversation (after reading a .env file, or after KryptCode
	// turned an echoed secret back into its placeholder), which goes to the
	// model API in a request body. Refusing those requests would break the
	// agent's session.
	switch f.UnboundPlaceholder {
	case "deny":
		c.DenyUnbound = true
	case "", "pass":
	default:
		bad("unbound_placeholder must be deny or pass, not %q", f.UnboundPlaceholder)
	}
	c.SecretsOverPlainHTTP = f.SecretsOverPlainHTTP
	if f.UpstreamProxy != "" {
		u, err := url.Parse(f.UpstreamProxy)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			bad("upstream_proxy %q must be an http:// or https:// URL", f.UpstreamProxy)
		} else {
			c.UpstreamProxy = u
		}
	}

	// Agents.
	for i, a := range f.Agents {
		where := fmt.Sprintf("agents[%d]", i)
		if !nameRe.MatchString(a.Name) {
			bad("%s: name %q must be lower case letters, digits, - or _", where, a.Name)
			continue
		}
		if _, dup := c.Agents[a.Name]; dup {
			bad("%s: agent %q listed twice", where, a.Name)
		}
		ag := Agent{Name: a.Name}
		switch {
		case a.TokenEnv != "" && a.TokenFile != "":
			bad("%s: use token_env or token_file, not both", where)
		case a.TokenEnv != "":
			c.PrivateEnv = append(c.PrivateEnv, a.TokenEnv)
			ag.Token = getenv(a.TokenEnv)
			if ag.Token == "" {
				bad("%s: environment variable %s is not set", where, a.TokenEnv)
			}
		case a.TokenFile != "":
			file := expand(a.TokenFile, baseDir, getenv)
			c.PrivateFiles = append(c.PrivateFiles, file)
			v, err := readSecretFile(file)
			if err != nil {
				bad("%s: %v", where, err)
			}
			ag.Token = v
		}
		if c.RequireAgentAuth && ag.Token == "" {
			bad("%s: require_agent_auth is on, so agent %q needs token_env or token_file", where, a.Name)
		}
		c.Agents[a.Name] = ag
	}
	checkAgents := func(where string, names []string) {
		for _, n := range names {
			if len(c.Agents) == 0 {
				bad("%s: names agent %q but no agents are defined", where, n)
				return
			}
			if _, ok := c.Agents[n]; !ok {
				bad("%s: unknown agent %q", where, n)
			}
		}
	}

	// Secrets.
	var list []secrets.Secret
	names := map[string]bool{}
	for i, s := range f.Secrets {
		where := fmt.Sprintf("secrets[%d]", i)
		if !nameRe.MatchString(s.Name) {
			bad("%s: name %q must be lower case letters, digits, - or _", where, s.Name)
			continue
		}
		where = fmt.Sprintf("secret %q", s.Name)
		if names[s.Name] {
			bad("%s: listed twice", where)
		}
		names[s.Name] = true
		sec := secrets.Secret{Name: s.Name, Placeholder: s.Placeholder, Agents: s.Agents, FromEnv: s.FromEnv}
		for _, e := range s.ExportAs {
			if !envNameRe.MatchString(e) {
				bad("%s: export_as %q is not a valid environment variable name", where, e)
			}
			sec.ExportAs = append(sec.ExportAs, e)
		}
		if sec.Placeholder == "" {
			sec.Placeholder = "kcp_" + s.Name
		}
		if !placeholderRe.MatchString(sec.Placeholder) {
			bad("%s: placeholder %q must be 5 to 128 letters, digits, _ . or -", where, sec.Placeholder)
		}
		sec.In = map[secrets.Location]bool{}
		if len(s.In) == 0 {
			sec.In[secrets.InHeader] = true
		}
		for _, l := range s.In {
			switch loc := secrets.Location(strings.ToLower(strings.TrimSpace(l))); loc {
			case secrets.InHeader, secrets.InQuery, secrets.InPath, secrets.InBody:
				sec.In[loc] = true
			default:
				bad("%s: in %q must be header, query, path or body", where, l)
			}
		}
		if len(s.Headers) == 1 && strings.TrimSpace(s.Headers[0]) == "*" {
			sec.Headers = nil
		} else {
			names := s.Headers
			if len(names) == 0 {
				names = secrets.DefaultHeaders
			}
			sec.Headers = map[string]bool{}
			for _, h := range names {
				if !headerRe.MatchString(h) {
					bad("%s: header name %q is not valid", where, h)
				}
				sec.Headers[http.CanonicalHeaderKey(h)] = true
			}
		}
		if len(s.Headers) > 0 && !sec.In[secrets.InHeader] {
			bad("%s: headers is set but in does not include header", where)
		}
		sources := 0
		for _, v := range []string{s.FromEnv, s.FromFile, s.Value} {
			if v != "" {
				sources++
			}
		}
		if sources != 1 {
			bad("%s: set exactly one of from_env, from_file or value", where)
		}
		if s.FromFile != "" {
			c.PrivateFiles = append(c.PrivateFiles, expand(s.FromFile, baseDir, getenv))
		}
		switch {
		case agentSide && s.Value == "":
			// Placeholders only; the values stay with kryptcode run.
			if s.FromFile != "" {
				if c.secretFiles == nil {
					c.secretFiles = map[string]string{}
				}
				c.secretFiles[s.Name] = expand(s.FromFile, baseDir, getenv)
			}
		case s.FromEnv != "":
			sec.Value = []byte(getenv(s.FromEnv))
			if len(sec.Value) == 0 {
				bad("%s: environment variable %s is not set", where, s.FromEnv)
			}
		case s.FromFile != "":
			v, err := readSecretFile(expand(s.FromFile, baseDir, getenv))
			if err != nil {
				bad("%s: %v", where, err)
			}
			sec.Value = []byte(v)
		case s.Value != "":
			sec.Value = []byte(s.Value)
			c.Warnings = append(c.Warnings, fmt.Sprintf("%s: value is written in the config file; prefer from_env or from_file", where))
		}
		if len(sec.Value) > 0 && len(sec.Value) < MinSecretLen {
			bad("%s: value is shorter than %d characters, too short to keep out of responses and logs safely", where, MinSecretLen)
		}
		if bytes.ContainsAny(sec.Value, "\r\n") {
			bad("%s: value contains a line break", where)
		}
		if len(s.Hosts) == 0 {
			bad("%s: hosts is empty; say where this secret may be sent", where)
		}
		for _, h := range s.Hosts {
			hp, err := policy.ParseHostPattern(h)
			if err != nil {
				bad("%s: %v", where, err)
				continue
			}
			if strings.TrimSpace(h) == "*" {
				bad("%s: host '*' would let the secret go to any site", where)
				continue
			}
			sec.Hosts = append(sec.Hosts, hp)
		}
		for _, p := range s.Paths {
			if err := policy.ValidatePathGlob(p); err != nil {
				bad("%s: %v", where, err)
			}
			sec.Paths = append(sec.Paths, p)
		}
		checkAgents(where, s.Agents)
		list = append(list, sec)
	}
	parseOAuth(f.OAuth, c, &list, bad, getenv, checkAgents)
	for i := range list {
		for j := range list {
			if i == j {
				continue
			}
			a, b := list[i], list[j]
			if a.Placeholder == b.Placeholder && i < j {
				bad("secrets %q and %q use the same placeholder", a.Name, b.Name)
			} else if a.Placeholder != b.Placeholder && strings.Contains(a.Placeholder, b.Placeholder) {
				bad("placeholder of %q contains the placeholder of %q; set placeholder: on one of them so neither is part of the other", a.Name, b.Name)
			}
			if len(a.Value) > 0 && bytes.Contains(a.Value, []byte(b.Placeholder)) {
				bad("secret %q's value contains the placeholder of %q", a.Name, b.Name)
			}
		}
		if len(list[i].Value) > 0 && bytes.Contains(list[i].Value, []byte(list[i].Placeholder)) {
			bad("secret %q's value contains its own placeholder", list[i].Name)
		}
	}
	exported := map[string]string{}
	for _, sec := range list {
		for _, e := range sec.ExportAs {
			if other, dup := exported[e]; dup && other != sec.Name {
				bad("%q and %q both export %s; an agent would get only one of them", other, sec.Name, e)
			}
			exported[e] = sec.Name
		}
	}
	if !c.RequireAgentAuth {
		c.Warnings = append(c.Warnings, "require_agent_auth is off, so any program on this machine that finds the gateway can use the rules and secrets of agent \"unknown\" (and any agent without a token)")
	}
	if c.RequireAgentAuth && len(c.Agents) == 0 {
		bad("require_agent_auth is on but no agents are listed, so every request would be refused")
	}
	c.Secrets = secrets.NewStore(list)

	// Rules.
	pol := &policy.Policy{Default: defAction}
	for i, r := range f.Rules {
		where := fmt.Sprintf("rules[%d]", i)
		if r.Name != "" {
			where = fmt.Sprintf("rule %q", r.Name)
		}
		pr := policy.Rule{Name: r.Name}
		if pr.Name == "" {
			pr.Name = fmt.Sprintf("rule-%d", i+1)
		}
		if r.Action == "" {
			bad("%s: action is missing (allow, deny or ask)", where)
		} else if a, err := policy.ParseAction(r.Action); err != nil {
			bad("%s: %v", where, err)
		} else {
			pr.Action = a
		}
		for _, h := range r.Hosts {
			hp, err := policy.ParseHostPattern(h)
			if err != nil {
				bad("%s: %v", where, err)
				continue
			}
			pr.Hosts = append(pr.Hosts, hp)
		}
		for _, p := range r.Paths {
			if err := policy.ValidatePathGlob(p); err != nil {
				bad("%s: %v", where, err)
			}
			pr.Paths = append(pr.Paths, p)
		}
		for _, m := range r.Methods {
			m = strings.ToUpper(strings.TrimSpace(m))
			if !methodRe.MatchString(m) {
				bad("%s: bad method %q", where, m)
			}
			pr.Methods = append(pr.Methods, m)
		}
		checkAgents(where, r.Agents)
		pr.Agents = r.Agents
		if len(r.Hosts) == 0 {
			c.Warnings = append(c.Warnings, fmt.Sprintf("%s: no hosts, so it matches every host", where))
		}
		pol.Rules = append(pol.Rules, pr)
	}
	c.Policy = pol
	parseMCP(f.MCP, c, bad, checkAgents)
	parseGraphQL(f.GraphQL, c, bad)
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return c, nil
}

// PrivateValue is a real credential an agent must not inherit, with a
// label that names it without showing it.
type PrivateValue struct {
	Label string
	Value string
}

// PrivateValues returns the real values behind this config's credentials,
// read the way kryptcode run reads them: from_env and from_file secrets,
// OAuth client secrets, and the tokens of every agent except the given one.
// Values that cannot be read, or are too short to match safely, are left
// out. Used by env and exec to find copies of secrets under other names.
func (c *Config) PrivateValues(getenv func(string) string, except string) []PrivateValue {
	var out []PrivateValue
	add := func(label, v string) {
		if len(v) >= MinSecretLen {
			out = append(out, PrivateValue{label, v})
		}
	}
	if c.Secrets != nil {
		for _, s := range c.Secrets.List() {
			switch {
			case len(s.Value) > 0:
				add("secret "+s.Name, string(s.Value))
			case s.FromEnv != "":
				add("secret "+s.Name, getenv(s.FromEnv))
			}
		}
	}
	for name, path := range c.secretFiles {
		if b, err := os.ReadFile(path); err == nil {
			add("secret "+name, strings.TrimRight(string(b), "\r\n"))
		}
	}
	for _, o := range c.OAuth {
		add("OAuth client secret "+o.Name, o.ClientSecret)
	}
	for name, a := range c.Agents {
		if name != except {
			add("token of agent "+name, a.Token)
		}
	}
	return out
}

func readSecretFile(path string) (string, error) {
	if err := fsutil.CheckPrivate(path); err != nil {
		return "", err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	v := strings.TrimRight(string(b), "\r\n")
	if v == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return v, nil
}

func expand(p, baseDir string, getenv func(string) string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		home := getenv("HOME")
		if home == "" {
			home, _ = os.UserHomeDir()
		}
		p = filepath.Join(home, strings.TrimPrefix(p, "~"))
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(baseDir, p)
	}
	return p
}
