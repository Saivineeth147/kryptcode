// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Command kryptcode is a local gateway for AI agent traffic.
package main

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/approve"
	"github.com/Saivineeth147/kryptcode/internal/audit"
	"github.com/Saivineeth147/kryptcode/internal/ca"
	"github.com/Saivineeth147/kryptcode/internal/config"
	"github.com/Saivineeth147/kryptcode/internal/oauth"
	"github.com/Saivineeth147/kryptcode/internal/policy"
	"github.com/Saivineeth147/kryptcode/internal/proxy"
)

//go:embed example.yaml
var exampleConfig []byte

// version is set at release time with -ldflags "-X main.version=...".
// Builds from `go install` fall back to the module version.
var version = "dev"

func versionString() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return strings.TrimPrefix(bi.Main.Version, "v")
	}
	return version
}

const usage = `kryptcode: one local gateway for everything your AI agents do

Usage:
  kryptcode init                       create the local CA, agent tokens and a starter config
  kryptcode run                        start the gateway
  kryptcode check                      check the config and show what it allows
  kryptcode env --agent NAME           print shell exports for an agent
  kryptcode exec --agent NAME -- CMD   run an agent with KryptCode set up
  kryptcode login NAME                 sign in to an OAuth connection in your browser
  kryptcode logout NAME                forget an OAuth sign-in
  kryptcode ca                         show the CA file and fingerprint
  kryptcode version

Flags for every command:
  --config PATH   config file (default $KRYPTCODE_CONFIG or ~/.kryptcode/kryptcode.yaml)
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "init":
		err = cmdInit(args)
	case "run":
		err = cmdRun(args)
	case "check":
		err = cmdCheck(args)
	case "env":
		err = cmdEnv(args)
	case "exec":
		err = cmdExec(args)
	case "ca":
		err = cmdCA(args)
	case "login":
		err = cmdLogin(args)
	case "logout":
		err = cmdLogout(args)
	case "version", "--version", "-v":
		fmt.Println("kryptcode", versionString())
	case "help", "--help", "-h":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		var ee exitError
		if errors.As(err, &ee) {
			os.Exit(int(ee))
		}
		fmt.Fprintln(os.Stderr, "kryptcode:", err)
		os.Exit(1)
	}
}

type exitError int

func (e exitError) Error() string { return fmt.Sprintf("exit %d", int(e)) }

func defaultConfigPath() string {
	if p := os.Getenv("KRYPTCODE_CONFIG"); p != "" {
		return p
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".kryptcode", "kryptcode.yaml")
}

func flags(name string) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	p := fs.String("config", defaultConfigPath(), "config file")
	return fs, p
}

func load(path string) (*config.Config, error) {
	return loadWith(path, config.Load)
}

// loadAgentSide is for env and exec, which run where the agent runs: the
// real secrets are not in that shell, and are not needed.
func loadAgentSide(path string) (*config.Config, error) {
	return loadWith(path, config.LoadAgentSide)
}

func loadWith(path string, loader func(string, func(string) string) (*config.Config, error)) (*config.Config, error) {
	c, err := loader(path, os.Getenv)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("no config at %s; run: kryptcode init", path)
		}
		return nil, fmt.Errorf("%s:\n%w", path, err)
	}
	for _, w := range c.Warnings {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
	return c, nil
}

func cmdInit(args []string) error {
	fs, path := flags("init")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dir := filepath.Dir(*path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	c, created, err := ca.LoadOrCreate(dir)
	if err != nil {
		return err
	}
	if created {
		fmt.Printf("Created local CA: %s\n", ca.CertPath(dir))
	} else {
		fmt.Printf("Using existing CA: %s\n", ca.CertPath(dir))
	}
	if err := c.WriteBundle(filepath.Join(dir, "ca-bundle.pem")); err != nil {
		return err
	}
	if _, err := os.Stat(*path); errors.Is(err, os.ErrNotExist) {
		if err := os.WriteFile(*path, exampleConfig, 0o600); err != nil {
			return err
		}
		fmt.Printf("Wrote starter config: %s\n", *path)
	} else {
		fmt.Printf("Config already exists, left as is: %s\n", *path)
	}
	agentsDir := filepath.Join(dir, "agents")
	if err := os.MkdirAll(agentsDir, 0o700); err != nil {
		return err
	}
	for _, name := range []string{"claude-code", "codex", "opencode", "openclaw"} {
		p := filepath.Join(agentsDir, name+".token")
		if _, err := os.Stat(p); err == nil {
			continue
		}
		b := make([]byte, 24)
		rand.Read(b)
		if err := os.WriteFile(p, []byte(hex.EncodeToString(b)+"\n"), 0o600); err != nil {
			return err
		}
	}
	fmt.Printf("Agent tokens: %s\n", agentsDir)
	fmt.Println(`
Next:
  1. Edit the config: which secrets, which hosts.
  2. Start KryptCode with the real secrets in its own environment:
       GITHUB_TOKEN=... kryptcode run
  3. In another terminal, start your agent through it:
       kryptcode exec --agent claude-code -- claude`)
	return nil
}

func cmdCheck(args []string) error {
	fs, path := flags("check")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := load(*path)
	if err != nil {
		return err
	}
	fmt.Printf("Config OK: %s\n", *path)
	fmt.Printf("Listen: %s   default: %s   audit log: %s\n", c.Listen, c.Policy.Default, c.AuditLog)
	if len(c.Agents) > 0 {
		var names []string
		for n := range c.Agents {
			names = append(names, n)
		}
		sort.Strings(names)
		fmt.Printf("Agents: %s\n", strings.Join(names, ", "))
	}
	fmt.Println("Secrets:")
	for _, s := range c.Secrets.List() {
		var hosts []string
		for _, h := range s.Hosts {
			hosts = append(hosts, h.Raw)
		}
		fmt.Printf("  %-14s placeholder %-28s only to %s\n", s.Name, s.Placeholder, strings.Join(hosts, ", "))
	}
	if len(c.OAuth) > 0 {
		fmt.Println("OAuth connections:")
		for _, o := range c.OAuth {
			var hosts []string
			for _, h := range o.ResourceHosts {
				hosts = append(hosts, h.Raw)
			}
			state := "signed in"
			if _, err := oauth.LoadGrant(grantsDir(c), o.Name); err != nil {
				state = "not signed in (kryptcode login " + o.Name + ")"
				if !errors.Is(err, oauth.ErrNoGrant) {
					state = err.Error()
				}
			}
			fmt.Printf("  %-14s placeholder %-28s only to %s; dpop %s; %s\n", o.Name, o.Placeholder, strings.Join(hosts, ", "), o.DPoP, state)
		}
	}
	if len(c.MCP) > 0 {
		fmt.Println("MCP servers (tool rules, first match wins):")
		for _, m := range c.MCP {
			hide := ""
			if m.HideDenied {
				hide = "; denied tools hidden from tool lists"
			}
			fmt.Printf("  %-14s %s; other tools: %s%s\n", m.Name, m.URL, m.Default, hide)
			for _, r := range m.Rules {
				who := ""
				if len(r.Agents) > 0 {
					who = " for " + strings.Join(r.Agents, ",")
				}
				fmt.Printf("    %-5s %s%s\n", r.Action, strings.Join(r.Tools, ", "), who)
			}
		}
	}
	fmt.Println("Rules (first match wins):")
	for _, r := range c.Policy.Rules {
		var hosts []string
		for _, h := range r.Hosts {
			hosts = append(hosts, h.Raw)
		}
		extra := ""
		if len(r.Methods) > 0 {
			extra += " methods " + strings.Join(r.Methods, ",")
		}
		if len(r.Paths) > 0 {
			extra += " paths " + strings.Join(r.Paths, ",")
		}
		if len(r.Agents) > 0 {
			extra += " agents " + strings.Join(r.Agents, ",")
		}
		fmt.Printf("  %-5s %-20s %s%s\n", r.Action, r.Name, strings.Join(hosts, ", "), extra)
	}
	return nil
}

func cmdCA(args []string) error {
	fs, path := flags("ca")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dir := filepath.Dir(*path)
	c, err := ca.Load(dir)
	if err != nil {
		return fmt.Errorf("%w (run: kryptcode init)", err)
	}
	fmt.Printf("CA certificate: %s\nCA bundle (system roots + KryptCode): %s\nSHA-256: %s\nExpires: %s\n",
		ca.CertPath(dir), filepath.Join(dir, "ca-bundle.pem"), c.Fingerprint(), c.Cert.NotAfter.Format("2006-01-02"))
	return nil
}

func cmdRun(args []string) error {
	fs, path := flags("run")
	wait := fs.Duration("approval-timeout", time.Minute, "how long an ask rule waits for an answer before refusing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	c, err := load(*path)
	if err != nil {
		return err
	}
	caDir := filepath.Dir(*path)
	authority, created, err := ca.LoadOrCreate(caDir)
	if err != nil {
		return err
	}
	if created {
		if err := authority.WriteBundle(filepath.Join(caDir, "ca-bundle.pem")); err != nil {
			return err
		}
	}
	al, err := audit.Open(c.AuditLog, c.Secrets.RedactString)
	if err != nil {
		return err
	}
	defer al.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ln, err := new(net.ListenConfig).Listen(ctx, "tcp", c.Listen)
	if err != nil {
		return err
	}
	logger := log.New(os.Stderr, "kryptcode: ", log.LstdFlags)
	al.OnError = func(err error) { logger.Printf("audit log write failed: %v", err) }
	var hooks proxy.Hooks
	if len(c.OAuth) > 0 {
		b := oauth.NewBroker(grantsDir(c), c.Secrets, oauth.FromConfig(c.OAuth, nil))
		hooks.Injectors = append(hooks.Injectors, proxy.BrokerInjector{Broker: b})
	}
	if isTerminal(os.Stdin) {
		hooks.Approver = approve.NewTerminal(os.Stdin, os.Stderr, *wait)
	} else if hasAsk(c) {
		logger.Printf("stdin is not a terminal, so requests that ask rules match will be refused")
	}
	srv := proxy.New(proxy.Options{Config: c, CA: authority, Audit: al, Logger: logger, Hooks: hooks})
	fmt.Fprintf(os.Stderr, "kryptcode %s listening on %s\n  CA: %s (sha256 %s...)\n  audit log: %s\n  secrets: %s\n",
		versionString(), ln.Addr(), ca.CertPath(caDir), authority.Fingerprint()[:16], c.AuditLog, strings.Join(c.Secrets.Names(), ", "))
	return srv.ListenAndServe(ctx, ln)
}

// agentEnv builds the environment an agent should run with.
func agentEnv(c *config.Config, agent string) (map[string]string, error) {
	ag, ok := c.Agents[agent]
	if len(c.Agents) > 0 && !ok {
		return nil, fmt.Errorf("agent %q is not in the config", agent)
	}
	dir := filepath.Dir(c.Path)
	if _, err := os.Stat(ca.CertPath(dir)); err != nil {
		return nil, fmt.Errorf("no CA yet; run: kryptcode init")
	}
	bundle := filepath.Join(dir, "ca-bundle.pem")
	u := &url.URL{Scheme: "http", Host: c.Listen}
	if ag.Token != "" {
		u.User = url.UserPassword(agent, ag.Token)
	} else {
		u.User = url.User(agent)
	}
	p := u.String()
	env := map[string]string{
		"HTTPS_PROXY": p, "https_proxy": p, "HTTP_PROXY": p, "http_proxy": p,
		"NO_PROXY": "localhost,127.0.0.1,::1", "no_proxy": "localhost,127.0.0.1,::1",
		"NODE_EXTRA_CA_CERTS":  ca.CertPath(dir),
		"NODE_USE_ENV_PROXY":   "1",
		"SSL_CERT_FILE":        bundle,
		"CODEX_CA_CERTIFICATE": bundle,
		"REQUESTS_CA_BUNDLE":   bundle,
		"CURL_CA_BUNDLE":       bundle,
		"GIT_SSL_CAINFO":       bundle,
		"KRYPTCODE_AGENT":      agent,
	}
	for _, s := range c.Secrets.List() {
		for _, e := range s.ExportAs {
			env[e] = s.Placeholder
		}
	}
	return env, nil
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func hasAsk(c *config.Config) bool {
	if c.Policy.Default == policy.Ask {
		return true
	}
	for _, r := range c.Policy.Rules {
		if r.Action == policy.Ask {
			return true
		}
	}
	for _, m := range c.MCP {
		if m.Default == policy.Ask {
			return true
		}
		for _, r := range m.Rules {
			if r.Action == policy.Ask {
				return true
			}
		}
	}
	return false
}

func cmdEnv(args []string) error {
	fs, path := flags("env")
	agent := fs.String("agent", "", "agent name from the config")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *agent == "" {
		return fmt.Errorf("--agent is required")
	}
	c, err := loadAgentSide(*path)
	if err != nil {
		return err
	}
	env, err := agentEnv(c, *agent)
	if err != nil {
		return err
	}
	var keys []string
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Printf("export %s=%s\n", k, shellQuote(env[k]))
	}
	return nil
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// childEnv is the current environment with the agent settings applied and
// every real secret removed, so the agent cannot read one from its own
// environment.
func childEnv(c *config.Config, set map[string]string) []string {
	secretVals := map[string]bool{}
	fromEnv := map[string]bool{}
	for _, s := range c.Secrets.List() {
		if len(s.Value) > 0 {
			secretVals[string(s.Value)] = true
		}
		if s.FromEnv != "" {
			fromEnv[s.FromEnv] = true
		}
	}
	var out []string
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		if _, override := set[k]; override {
			continue
		}
		if fromEnv[k] || secretVals[v] {
			continue
		}
		out = append(out, kv)
	}
	for k, v := range set {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}

func cmdExec(args []string) error {
	fs, path := flags("exec")
	agent := fs.String("agent", "", "agent name from the config")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rest := fs.Args()
	if *agent == "" || len(rest) == 0 {
		return fmt.Errorf("usage: kryptcode exec --agent NAME -- COMMAND [ARGS...]")
	}
	c, err := loadAgentSide(*path)
	if err != nil {
		return err
	}
	env, err := agentEnv(c, *agent)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(context.Background(), rest[0], rest[1:]...) //nolint:gosec // running the user's chosen agent is what exec is for
	cmd.Env = childEnv(c, env)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	signal.Ignore(os.Interrupt) // the child gets Ctrl-C from the terminal
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return exitError(ee.ExitCode())
		}
		return err
	}
	return nil
}

func grantsDir(c *config.Config) string { return filepath.Join(c.Home, "grants") }

func findConn(c *config.Config, name string) (*config.OAuthConn, error) {
	for i := range c.OAuth {
		if c.OAuth[i].Name == name {
			return &c.OAuth[i], nil
		}
	}
	return nil, fmt.Errorf("no oauth connection named %q in the config", name)
}

func cmdLogin(args []string) error {
	fs, path := flags("login")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: kryptcode login NAME")
	}
	c, err := load(*path)
	if err != nil {
		return err
	}
	oc, err := findConn(c, fs.Arg(0))
	if err != nil {
		return err
	}
	conn := oauth.FromConfig([]config.OAuthConn{*oc}, nil)[0]
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	lp := oauth.LoginParams{
		Connection: oc.Name, Client: conn.Client, Scopes: oc.Scopes, AuthParams: oc.AuthParams,
		DPoP: oc.DPoP, RedirectPort: oc.RedirectPort,
	}
	if oc.Provider == "mcp" {
		if err := mcpLogin(ctx, oc, &lp); err != nil {
			return err
		}
	}
	g, err := oauth.Login(ctx, lp, func(u string) error {
		fmt.Printf("Open this link to sign in to %s:\n\n  %s\n\nWaiting for the browser...\n", oc.Name, u)
		openBrowser(u)
		return nil
	})
	if err != nil {
		return err
	}
	if err := oauth.SaveGrant(grantsDir(c), g); err != nil {
		return err
	}
	fmt.Printf("Signed in. KryptCode keeps the refresh token in %s; agents use %s.\n", grantsDir(c), oc.Placeholder)
	return nil
}

// mcpLogin finds the MCP server's authorization server and arranges for
// a client to be registered once the redirect URI is known.
func mcpLogin(ctx context.Context, oc *config.OAuthConn, lp *oauth.LoginParams) error {
	hc := &http.Client{Timeout: 30 * time.Second}
	d, err := oauth.Discover(ctx, hc, oc.Resource)
	if err != nil {
		return fmt.Errorf("%s: %w", oc.Name, err)
	}
	fmt.Printf("%s signs in at %s\n", oc.Resource, d.Issuer)
	if len(lp.Scopes) == 0 {
		lp.Scopes = d.Scopes
	}
	lp.Register = func(ctx context.Context, redirect string) (*oauth.Registration, error) {
		if oc.ClientID != "" {
			r := d.Registration
			r.ClientID, r.ClientSecret, r.AuthStyle = oc.ClientID, oc.ClientSecret, oc.AuthStyle
			return &r, nil
		}
		return oauth.Register(ctx, hc, d, redirect)
	}
	return nil
}

func cmdLogout(args []string) error {
	fs, path := flags("logout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: kryptcode logout NAME")
	}
	c, err := load(*path)
	if err != nil {
		return err
	}
	oc, err := findConn(c, fs.Arg(0))
	if err != nil {
		return err
	}
	g, err := oauth.LoadGrant(grantsDir(c), oc.Name)
	if errors.Is(err, oauth.ErrNoGrant) {
		fmt.Printf("%s is not signed in.\n", oc.Name)
		return nil
	}
	if err != nil {
		return err
	}
	conn := oauth.FromConfig([]config.OAuthConn{*oc}, nil)[0]
	if g.Client != nil {
		g.Client.Apply(conn.Client)
	}
	revoked := "The provider has no revocation endpoint in the config, so also remove the app's access in the provider's settings."
	tok := g.RefreshToken
	if tok == "" {
		tok = g.AccessToken
	}
	switch err := conn.Client.Revoke(context.Background(), tok); {
	case err == nil:
		revoked = "The provider revoked the refresh token."
	case !errors.Is(err, oauth.ErrNoRevocation):
		return fmt.Errorf("revoking at the provider failed, the sign-in is kept so you can retry: %w", err)
	}
	if err := os.Remove(filepath.Join(grantsDir(c), oc.Name+".json")); err != nil {
		return err
	}
	fmt.Printf("Removed the saved sign-in for %s. %s Restart kryptcode run to drop tokens it holds in memory.\n", oc.Name, revoked)
	return nil
}

// openBrowser tries the platform's opener; failure is fine, the link is printed.
func openBrowser(u string) {
	if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
		return
	}
	var cmd *exec.Cmd
	// The URL is built from the config's auth_url, which must be http(s);
	// fixed programs, one argument each.
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.CommandContext(context.Background(), "open", u) //nolint:gosec // fixed program, URL argument checked above
	case "windows":
		cmd = exec.CommandContext(context.Background(), "rundll32", "url.dll,FileProtocolHandler", u) //nolint:gosec // fixed program, URL argument checked above
	default:
		cmd = exec.CommandContext(context.Background(), "xdg-open", u) //nolint:gosec // fixed program, URL argument checked above
	}
	_ = cmd.Start() // the link is printed too, so a failure here is fine
}
