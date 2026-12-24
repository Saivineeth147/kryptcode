// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Package config reads and checks kryptcode.yaml.
package config

import (
	"bytes"
	"encoding/binary"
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
	"runtime"
	"strings"
	"unicode/utf16"

	"gopkg.in/yaml.v3"

	"github.com/Saivineeth147/kryptcode/internal/fsutil"
	"github.com/Saivineeth147/kryptcode/internal/graphql"
	"github.com/Saivineeth147/kryptcode/internal/keystore"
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
	OpPath                 string        `yaml:"op_path"`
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
	Name          string        `yaml:"name"`
	Placeholder   string        `yaml:"placeholder"`
	FromEnv       string        `yaml:"from_env"`
	FromFile      string        `yaml:"from_file"`
	FromKeychain  *KeychainFile `yaml:"from_keychain"`
	From1Password string        `yaml:"from_1password"`
	Value         string        `yaml:"value"`
	Hosts         []string      `yaml:"hosts"`
	Agents        []string      `yaml:"agents"`
	ExportAs      []string      `yaml:"export_as"`
	In            []string      `yaml:"in"`
	Headers       []string      `yaml:"headers"`
	Paths         []string      `yaml:"paths"`
}

// KeychainFile names an item in the macOS keychain.
type KeychainFile struct {
	Service string `yaml:"service"`
	Account string `yaml:"account"`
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
	signIn    string // see Options.SignIn

	// NotRead maps the secrets whose key was left in a key store to the
	// store's name.
	NotRead map[string]string
}

// Options say how much of a config to load.
type Options struct {
	Getenv func(string) string
	// AgentSide: for an agent's environment. No secret value and no OAuth
	// client credential is read.
	AgentSide bool
	// SkipStores: do not read the keychain or 1Password, which may ask the
	// user. Those secrets have no value then.
	SkipStores bool
	// SignIn names the one connection whose credentials are needed. The
	// secrets, tokens and other connections may lack theirs.
	SignIn string
	// CheckStores: as SkipStores, but report a store that cannot work on
	// this machine. The store's tool is looked for and not started.
	CheckStores bool
	// Reading, if set, is told before each read from a store, so that a
	// prompt does not come as a surprise.
	Reading func(secret, store string)

	stores keyReader // tests; nil means the real ones
	// allow1Password is for tests. from_1password and op_path are refused
	// until they have been tried with the real app, and only this package
	// can say otherwise.
	allow1Password bool
}

// keyReader is a keystore.Reader, or a fake one in tests.
type keyReader interface {
	KeychainReady() error
	Keychain(service, account string) ([]byte, error)
	OnePasswordReady() error
	OnePassword(ref string) ([]byte, error)
}

// storeRead is a secret to be read from a key store.
type storeRead struct {
	secret int // its place in the list
	store  string
	ready  func(keyReader) error
	get    func(keyReader) ([]byte, error)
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
	return LoadWith(path, Options{Getenv: getenv})
}

// LoadAgentSide reads a config to set up an agent's environment. It does
// not read secret values or OAuth client credentials: the agent's shell
// should not hold them, and the agent only needs placeholders.
func LoadAgentSide(path string, getenv func(string) string) (*Config, error) {
	return LoadWith(path, Options{Getenv: getenv, AgentSide: true})
}

// LoadWith reads and checks a config file as the options say.
func LoadWith(path string, o Options) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := parse(b, filepath.Dir(path), o)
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
	return parse(b, baseDir, Options{Getenv: getenv})
}

func parse(b []byte, baseDir string, o Options) (*Config, error) {
	getenv, agentSide := o.Getenv, o.AgentSide || o.SignIn != ""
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
	c := &Config{Agents: map[string]Agent{}, agentSide: o.AgentSide, signIn: o.SignIn}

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
	if f.OpPath != "" && !o.allow1Password {
		bad("op_path is not available yet, and neither is from_1password; remove it")
	}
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
			if ag.Token == "" && o.SignIn == "" {
				bad("%s: environment variable %s is not set", where, a.TokenEnv)
			}
		case a.TokenFile != "":
			file := expand(a.TokenFile, baseDir, getenv)
			c.PrivateFiles = append(c.PrivateFiles, file)
			v, err := readSecretFile(file)
			if err != nil && o.SignIn == "" {
				bad("%s: %v", where, err)
			}
			ag.Token = v
		}
		if c.RequireAgentAuth && ag.Token == "" && o.SignIn == "" {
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
	var reads []storeRead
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
		for _, set := range []bool{s.FromEnv != "", s.FromFile != "", s.FromKeychain != nil, s.From1Password != "", s.Value != ""} {
			if set {
				sources++
			}
		}
		if sources != 1 {
			bad("%s: set exactly one of from_env, from_file, from_keychain or value", where)
		}
		if k := s.FromKeychain; k != nil {
			if err := keystore.CheckName(k.Service); err != nil {
				bad("%s: from_keychain: service %w", where, err)
			}
			if err := keystore.CheckName(k.Account); err != nil {
				bad("%s: from_keychain: account %w", where, err)
			}
			reads = append(reads, storeRead{len(list), "the keychain", keyReader.KeychainReady, func(r keyReader) ([]byte, error) { return r.Keychain(k.Service, k.Account) }})
		}
		if s.From1Password != "" && !o.allow1Password {
			bad("%s: from_1password is not available yet; use from_keychain, from_env or from_file", where)
		} else if s.From1Password != "" {
			if err := keystore.CheckRef(s.From1Password); err != nil {
				bad("%s: from_1password %w", where, err)
			}
			reads = append(reads, storeRead{len(list), "1Password", keyReader.OnePasswordReady, func(r keyReader) ([]byte, error) { return r.OnePassword(s.From1Password) }})
		}
		if s.FromFile != "" {
			c.PrivateFiles = append(c.PrivateFiles, expand(s.FromFile, baseDir, getenv))
		}
		switch {
		case s.FromKeychain != nil, s.From1Password != "":
			// Read at the end, once the rest of the config is known to be good.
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
			file := expand(s.FromFile, baseDir, getenv)
			v, err := readSecretFile(file)
			if err != nil {
				bad("%s: %v", where, err)
			} else if note := fsutil.Note(file); note != "" {
				c.Warnings = append(c.Warnings, where+": "+note)
			}
			sec.Value = []byte(v)
		case s.Value != "":
			sec.Value = []byte(s.Value)
			c.Warnings = append(c.Warnings, fmt.Sprintf("%s: value is written in the config file; prefer from_env, from_file or, on macOS, from_keychain", where))
		}
		checkValue(where, sec.Value, bad)
		if len(s.Hosts) == 0 {
			bad("%s: hosts is empty; say where this secret may be sent", where)
		}
		for _, h := range s.Hosts {
			hp, err := policy.ParseHostPattern(h)
			if err != nil {
				bad("%s: %v", where, err)
				continue
			}
			switch hp.Reach() {
			case policy.Anyone:
				bad("%s: host '%s' would let the secret go to any site; name the hosts it is for", where, h)
				continue
			case policy.Shared:
				c.Warnings = append(c.Warnings, sharedHost(where, h, "secret"))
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
		}
		checkPlaceholders(list, i, bad)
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
	if len(errs) == 0 && !agentSide && !o.SkipStores && len(reads) > 0 {
		r := o.stores
		if r == nil {
			r = c.keyReader(expandIfSet(f.OpPath, baseDir, getenv))
		}
		if o.CheckStores {
			c.checkStores(list, reads, r, bad)
		} else {
			c.readStores(list, reads, r, o.Reading, bad)
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return c, nil
}

func (c *Config) keyReader(opPath string) keyReader {
	if opPath != "" {
		// Relative when the config was named by a relative path.
		if abs, err := filepath.Abs(opPath); err == nil {
			opPath = abs
		}
	}
	return &keystore.Reader{OpPath: opPath, Environ: c.withoutOwnSecrets(os.Environ())}
}

// checkStores checks the key stores as far as that goes without reading.
func (c *Config) checkStores(list []secrets.Secret, reads []storeRead, r keyReader, bad func(string, ...any)) {
	c.NotRead = map[string]string{}
	told := map[string]bool{}
	for _, rd := range reads {
		name := list[rd.secret].Name
		c.NotRead[name] = rd.store
		if err := rd.ready(r); err != nil && !told[rd.store] {
			told[rd.store] = true // the same for every secret there
			bad("secret %q: %w", name, err)
		}
	}
}

// readStores fills in the values that come from key stores.
func (c *Config) readStores(list []secrets.Secret, reads []storeRead, r keyReader, reading func(secret, store string), bad func(string, ...any)) {
	for _, rd := range reads {
		sec := &list[rd.secret]
		where := fmt.Sprintf("secret %q", sec.Name)
		if reading != nil {
			reading(sec.Name, rd.store)
		}
		v, err := rd.get(r)
		if err != nil {
			bad("%s: %w", where, err)
			continue
		}
		sec.Value = v
		checkValue(where, v, bad)
		checkPlaceholders(list, rd.secret, bad)
		if rd.store == "the keychain" && len(v) == keychainPromptMax {
			c.Warnings = append(c.Warnings, fmt.Sprintf("%s: the keychain value is exactly %d characters long. The security command cuts longer keys to that length when it asks for one, so check that the key is whole", where, keychainPromptMax))
		}
	}
	c.Secrets = secrets.NewStore(list)
}

// keychainPromptMax is the longest value that security takes at its own
// prompt. It drops the rest without a word.
const keychainPromptMax = 128

// withoutOwnSecrets is environ without the variables this config reads
// credentials from: the tools of a key store have no use for them.
func (c *Config) withoutOwnSecrets(environ []string) []string {
	own := map[string]bool{}
	for _, k := range c.PrivateEnv {
		own[EnvKey(k)] = true
	}
	for _, s := range c.Secrets.List() {
		if s.FromEnv != "" {
			own[EnvKey(s.FromEnv)] = true
		}
	}
	out := []string{} // not nil, which would mean all of it
	for _, kv := range environ {
		if k, _, _ := strings.Cut(kv, "="); !own[EnvKey(k)] {
			out = append(out, kv)
		}
	}
	return out
}

func checkValue(where string, v []byte, bad func(string, ...any)) {
	if len(v) > 0 && len(v) < MinSecretLen {
		bad("%s: value is shorter than %d characters, too short to keep out of responses and logs safely", where, MinSecretLen)
	}
	if bytes.ContainsAny(v, "\r\n") {
		bad("%s: value contains a line break", where)
	}
}

// checkPlaceholders reports placeholders inside the value of list[i].
func checkPlaceholders(list []secrets.Secret, i int, bad func(string, ...any)) {
	for j := range list {
		switch {
		case len(list[i].Value) == 0 || !bytes.Contains(list[i].Value, []byte(list[j].Placeholder)):
		case i == j:
			bad("secret %q's value contains its own placeholder", list[i].Name)
		default:
			bad("secret %q's value contains the placeholder of %q", list[i].Name, list[j].Name)
		}
	}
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
			add("secret "+name, fileText(b))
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
	v := fileText(b)
	if v == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return v, nil
}

// fileText is the text of a key or token file without the line break at its
// end. Notepad and Windows PowerShell put a mark in front that is not part of
// the text, and PowerShell's > writes UTF-16.
func fileText(b []byte) string {
	for mark, order := range map[string]binary.ByteOrder{"\xff\xfe": binary.LittleEndian, "\xfe\xff": binary.BigEndian} {
		if rest, ok := bytes.CutPrefix(b, []byte(mark)); ok && len(rest)%2 == 0 {
			u := make([]uint16, len(rest)/2)
			for i := range u {
				u[i] = order.Uint16(rest[2*i:])
			}
			b = []byte(string(utf16.Decode(u)))
			break
		}
	}
	return strings.TrimRight(strings.TrimPrefix(string(b), "\ufeff"), "\r\n")
}

// EnvKey is the name of an environment variable the way this system compares
// names: on Windows, upper and lower case are the same.
func EnvKey(name string) string {
	if runtime.GOOS == "windows" {
		return strings.ToUpper(name)
	}
	return name
}

func expandIfSet(p, baseDir string, getenv func(string) string) string {
	if p == "" {
		return ""
	}
	return expand(p, baseDir, getenv)
}

func expand(p, baseDir string, getenv func(string) string) string {
	if p == "~" || strings.HasPrefix(p, "~/") || runtime.GOOS == "windows" && strings.HasPrefix(p, `~\`) {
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
