// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Command kryptcode is a local gateway for AI agent traffic.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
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
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/approve"
	"github.com/Saivineeth147/kryptcode/internal/audit"
	"github.com/Saivineeth147/kryptcode/internal/ca"
	"github.com/Saivineeth147/kryptcode/internal/config"
	"github.com/Saivineeth147/kryptcode/internal/fsutil"
	"github.com/Saivineeth147/kryptcode/internal/lock"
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

type command struct{ name, args, summary, example string }

// commands lists every command for help output, in the order shown.
var commands = []command{
	{"init", "", "create the local CA, agent tokens and a starter config", "kryptcode init"},
	{"run", "", "start the gateway", "kryptcode run --approval-timeout 2m"},
	{"check", "", "check the config and show what it allows", "kryptcode check"},
	{"doctor", "", "check that the gateway is running and swaps secrets as configured", "kryptcode doctor --agent claude-code"},
	{"env", "--agent NAME", "print shell exports for an agent", "eval \"$(kryptcode env --agent codex)\""},
	{"exec", "--agent NAME [--lock] -- CMD", "run an agent with KryptCode set up", "kryptcode exec --agent claude-code -- claude"},
	{"status", "", "say whether this session runs behind KryptCode", "kryptcode status"},
	{"why", "URL", "say which rule allows, asks about or blocks a request", "kryptcode why --agent codex --method DELETE https://api.github.com/repos/me/app"},
	{"refusals", "", "list recently refused requests from the audit log", "kryptcode refusals --agent claude-code"},
	{"login", "NAME", "sign in to an OAuth connection in your browser", "kryptcode login github"},
	{"logout", "NAME", "forget an OAuth sign-in", "kryptcode logout github"},
	{"scan", "[PATH]", "check CI workflows for AI agents that outsiders can steer", "kryptcode scan --format sarif > kryptcode.sarif"},
	{"ca", "", "show the CA file and fingerprint", "kryptcode ca"},
	{"hook", "session-start", "answer a hook of the agent plugins", "kryptcode hook session-start"},
	{"completion", "bash|zsh|fish", "print a shell completion script", "eval \"$(kryptcode completion bash)\""},
	{"version", "", "print the version", "kryptcode version"},
}

func usageText() string {
	var b strings.Builder
	b.WriteString("kryptcode: one local gateway for everything your AI agents do\n\nUsage:\n")
	for _, c := range commands {
		left := strings.TrimSpace("kryptcode " + c.name + " " + c.args)
		fmt.Fprintf(&b, "  %-38s %s\n", left, c.summary)
	}
	b.WriteString("\nFlags for every command:\n  --config PATH   config file (default $KRYPTCODE_CONFIG or ~/.kryptcode/kryptcode.yaml)\n")
	b.WriteString("\nRun \"kryptcode help COMMAND\" for a command's flags and an example.\nDocs: https://kryptcode.com/docs\n")
	return b.String()
}

// suggest returns the known command closest to name, if it is a likely typo.
func suggest(name string) string {
	best, bestD := "", 3
	for _, c := range commands {
		if d := editDistance(name, c.name); d < bestD {
			best, bestD = c.name, d
		}
	}
	return best
}

func editDistance(a, b string) int {
	prev := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur := make([]int, len(b)+1)
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(b)]
}

func main() {
	if code, ok := lock.Stage(os.Args); ok {
		os.Exit(code)
	}
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usageText())
		os.Exit(2)
	}
	os.Exit(runMain(os.Args[1], os.Args[2:]))
}

func runMain(cmd string, args []string) int {
	var err error
	switch cmd {
	case "init":
		err = cmdInit(args)
	case "run":
		err = cmdRun(args)
	case "check":
		err = cmdCheck(args)
	case "doctor":
		err = cmdDoctor(args)
	case "env":
		err = cmdEnv(args)
	case "exec":
		err = cmdExec(args)
	case "status":
		err = cmdStatus(args)
	case "why":
		err = cmdWhy(args)
	case "refusals":
		err = cmdRefusals(args)
	case "hook":
		err = cmdHook(args)
	case "scan":
		err = cmdScan(args)
	case "ca":
		err = cmdCA(args)
	case "login":
		err = cmdLogin(args)
	case "logout":
		err = cmdLogout(args)
	case "completion":
		err = cmdCompletion(args)
	case "version", "--version", "-v":
		err = cmdVersion(args)
	case "help", "--help", "-h":
		if len(args) > 0 && slices.ContainsFunc(commands, func(c command) bool { return c.name == args[0] }) {
			// Same output as "kryptcode CMD --help".
			return runMain(args[0], []string{"--help"})
		}
		if len(args) > 0 && !slices.Contains([]string{"help", "--help", "-h"}, args[0]) {
			return unknownCommand(args[0])
		}
		fmt.Print(usageText())
	default:
		return unknownCommand(cmd)
	}
	if err != nil {
		var ee exitError
		if errors.As(err, &ee) {
			return int(ee)
		}
		fmt.Fprintln(os.Stderr, "kryptcode:", err)
		return 1
	}
	return 0
}

func unknownCommand(cmd string) int {
	fmt.Fprintf(os.Stderr, "kryptcode: unknown command %q\n", cmd)
	if s := suggest(cmd); s != "" {
		fmt.Fprintf(os.Stderr, "Did you mean: kryptcode %s\n", s)
	}
	fmt.Fprint(os.Stderr, "Run \"kryptcode help\" for the list of commands.\n")
	return 2
}

type exitError int

func (e exitError) Error() string { return fmt.Sprintf("exit %d", int(e)) }

func defaultConfigPath() string {
	if p := os.Getenv("KRYPTCODE_CONFIG"); p != "" {
		return p
	}
	return homeConfigPath()
}

func homeConfigPath() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".kryptcode", "kryptcode.yaml")
}

func flags(name string) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	p := fs.String("config", defaultConfigPath(), "config file")
	fs.Usage = func() {
		out := fs.Output()
		for _, c := range commands {
			if c.name == name {
				fmt.Fprintf(out, "Usage: %s\n\n%s.\n\nFlags:\n", strings.TrimSpace("kryptcode "+name+" "+c.args), upperFirst(c.summary))
				fs.PrintDefaults()
				fmt.Fprintf(out, "\nExample:\n  %s\n", c.example)
				return
			}
		}
		fs.PrintDefaults()
	}
	return fs, p
}

// configFlag is the --config that a suggested command needs, if any.
func configFlag(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil || abs == defaultConfigPath() {
		return ""
	}
	if strings.ContainsAny(abs, " '()&;$") {
		return ` --config "` + abs + `"`
	}
	return " --config " + abs
}

func cmdVersion(args []string) error {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(fs.Output(), "Usage: kryptcode version\n\nPrint the version.\n") }
	if err := parse(fs, args); err != nil {
		return err
	}
	fmt.Println("kryptcode", versionString())
	return nil
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// parse parses a command's flags. --help prints the command's help to
// stdout and exits 0; a bad flag prints the error and help to stderr and
// exits 2.
func parse(fs *flag.FlagSet, args []string) error {
	var buf bytes.Buffer
	fs.SetOutput(&buf)
	err := fs.Parse(args)
	fs.SetOutput(nil)
	switch {
	case errors.Is(err, flag.ErrHelp):
		_, _ = os.Stdout.Write(buf.Bytes())
		return exitError(0)
	case err != nil:
		_, _ = os.Stderr.Write(buf.Bytes())
		return exitError(2)
	}
	return nil
}

func load(path string) (*config.Config, error) {
	return loadWith(path, config.Options{Reading: sayReading})
}

// noRoots is for ca.NoSystemRoots.
const noRoots = "this system has no list of CAs, so no server can be trusted; install the ca-certificates package, then restart kryptcode run"

// loadForSignIn is for login and logout. They need the settings of one OAuth
// connection, not the keys, so nobody is asked to unlock a key store.
func loadForSignIn(path, conn string) (*config.Config, error) {
	return loadWith(path, config.Options{SkipStores: true, SignIn: conn})
}

// sayReading announces each read from a key store.
func sayReading(secret, store string) {
	fmt.Fprintf(os.Stderr, "kryptcode: reading secret %q from %s; approve it if you are asked\n", secret, store)
}

// loadAgentSide is for env and exec, which run where the agent runs: the
// real secrets are not in that shell, and are not needed.
func loadAgentSide(path string) (*config.Config, error) {
	return loadWith(path, config.Options{AgentSide: true})
}

// opensVault names the variables that open 1Password for its command line
// tool: tokens, and the sessions of op signin, one per account. An agent
// that has one can read every key there.
func opensVault(name string) bool {
	name = strings.ToUpper(name) // Windows does not tell case apart
	return name == "OP_SERVICE_ACCOUNT_TOKEN" || name == "OP_CONNECT_TOKEN" || strings.HasPrefix(name, "OP_SESSION_")
}

// readConfig reads the config, and wipes the keys that it names from where
// macOS shows the environment of this process. It does so before it reads a
// key store too, which can wait minutes for an answer.
func readConfig(path string, o config.Options) (*config.Config, error) {
	o.Getenv = os.Getenv
	closeOwn(filepath.Dir(path), filepath.Base(path), false)
	if lock.ShowsEnvironments {
		if c, err := config.LoadAgentSide(path, os.Getenv); err == nil {
			lock.WipeEnv(credentialVars(c))
		}
	}
	c, err := config.LoadWith(path, o)
	if err == nil {
		closeOwn(c.Home, "", false)
		lock.WipeEnv(credentialVars(c))
	}
	return c, err
}

func loadWith(path string, o config.Options) (*config.Config, error) {
	c, err := readConfig(path, o)
	if err != nil {
		if configGone(path, err) {
			return nil, missingConfig(path)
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
	if err := parse(fs, args); err != nil {
		return err
	}
	dir := filepath.Dir(*path)
	if !fileExists(ca.KeyPath(dir)) {
		if err := fsutil.CanProtect(dir); err != nil {
			return err
		}
	}
	if err := fsutil.MkdirPrivate(dir); err != nil {
		return err
	}
	if err := closeAll(dir, filepath.Base(*path)); err != nil {
		return err
	}
	var c *ca.CA
	var created bool
	var err error
	why := ca.Unusable(dir, time.Now())
	if why != "" {
		c, err = ca.Renew(dir)
	} else {
		c, created, err = ca.LoadOrCreate(dir)
	}
	switch {
	case err != nil:
		return err
	case why != "":
		fmt.Printf("Made a new local CA, because %s: %s\nRestart kryptcode run and your agents, so that they use it.\n", why, ca.CertPath(dir))
	case created:
		fmt.Printf("Created local CA: %s\n", ca.CertPath(dir))
	default:
		fmt.Printf("Using existing CA: %s\n", ca.CertPath(dir))
	}
	if err := c.WriteBundle(filepath.Join(dir, "ca-bundle.pem")); err != nil {
		return err
	}
	if _, err := os.Stat(*path); errors.Is(err, os.ErrNotExist) {
		if err := fsutil.WriteFileAtomic(*path, exampleConfig, 0o600); err != nil {
			return err
		}
		fmt.Printf("Wrote starter config: %s\n", *path)
	} else {
		fmt.Printf("Config already exists, left as is: %s\n", *path)
	}
	agentsDir := filepath.Join(dir, "agents")
	if err := fsutil.MkdirPrivate(agentsDir); err != nil {
		return err
	}
	for _, name := range []string{"claude-code", "codex", "copilot", "grok", "muse", "opencode", "openclaw"} {
		p := filepath.Join(agentsDir, name+".token")
		if _, err := os.Stat(p); err == nil {
			continue
		}
		b := make([]byte, 24)
		rand.Read(b)
		if err := fsutil.WriteFileAtomic(p, []byte(hex.EncodeToString(b)+"\n"), 0o600); err != nil {
			return err
		}
	}
	fmt.Printf("Agent tokens: %s\n", agentsDir)
	found, keys := detect(exec.LookPath, os.Getenv)
	if len(found) > 0 {
		fmt.Printf("\nAgents found on this machine: %s\n", strings.Join(found, ", "))
	}
	for _, k := range keys {
		fmt.Printf("%s is set in this shell. To keep it out of your agents too, uncomment the %q secret in the config, then start KryptCode with it.\n", k.env, k.secret)
	}
	agent, bin := "claude-code", "claude"
	if len(found) > 0 {
		bin = found[0]
		agent = agentBinaries[bin]
	}
	at := configFlag(*path)
	run := "GITHUB_TOKEN=... kryptcode run" + at
	if runtime.GOOS == "windows" {
		run = "$env:GITHUB_TOKEN = '...'; kryptcode run" + at // PowerShell
	}
	fmt.Printf(`
Next:
  1. Edit the config: which secrets, which hosts.
  2. Start KryptCode with the real secrets in its own environment:
       %s
  3. In another terminal, check the setup:
       kryptcode doctor%s
  4. Start your agent through it:
       %s
`, run, at, strings.Replace(startCommand(agent, bin), "kryptcode exec", "kryptcode exec"+at, 1))
	return nil
}

// startCommand is the command that starts an agent through KryptCode.
func startCommand(agent, bin string) string {
	if bin == "muse" {
		bin += " --sandbox-network enabled" // see museNetwork
	}
	return "kryptcode exec --agent " + agent + " -- " + bin
}

// agentBinaries maps the commands of known agents to their names in the
// starter config.
var agentBinaries = map[string]string{"claude": "claude-code", "codex": "codex", "copilot": "copilot", "grok": "grok", "muse": "muse", "opencode": "opencode", "openclaw": "openclaw"}

type detectedKey struct{ env, secret string }

// detect lists the known agents on PATH and the model API keys set in the
// environment that the starter config has a (commented) secret for. It only
// reports names; values are never read beyond checking they are set.
func detect(lookPath func(string) (string, error), getenv func(string) string) ([]string, []detectedKey) {
	var found []string
	for _, b := range []string{"claude", "codex", "copilot", "grok", "muse", "opencode", "openclaw"} {
		if _, err := lookPath(b); err == nil {
			found = append(found, b)
		}
	}
	var keys []detectedKey
	for _, k := range []detectedKey{{"ANTHROPIC_API_KEY", "anthropic"}, {"OPENAI_API_KEY", "openai"}} {
		if getenv(k.env) != "" {
			keys = append(keys, k)
		}
	}
	return found, keys
}

// checkReport is what `kryptcode check` shows, also as JSON.
type checkReport struct {
	Config   string        `json:"config"`
	Listen   string        `json:"listen"`
	Default  string        `json:"default"`
	AuditLog string        `json:"audit_log"`
	Agents   []string      `json:"agents"`
	Warnings []string      `json:"warnings"`
	Secrets  []checkSecret `json:"secrets"`
	OAuth    []checkSecret `json:"oauth"`
	MCP      []checkMCP    `json:"mcp"`
	Rules    []checkRule   `json:"rules"`
}

type checkSecret struct {
	Name        string   `json:"name"`
	Placeholder string   `json:"placeholder"`
	Hosts       []string `json:"hosts"`
	DPoP        string   `json:"dpop,omitempty"`
	State       string   `json:"state,omitempty"`
}

type checkMCP struct {
	Name       string      `json:"name"`
	URL        string      `json:"url"`
	Default    string      `json:"default"`
	HideDenied bool        `json:"hide_denied"`
	Tools      []checkRule `json:"tools"`
}

type checkRule struct {
	Action  string   `json:"action"`
	Name    string   `json:"name,omitempty"`
	Hosts   []string `json:"hosts,omitempty"`
	Tools   []string `json:"tools,omitempty"`
	Methods []string `json:"methods,omitempty"`
	Paths   []string `json:"paths,omitempty"`
	Agents  []string `json:"agents,omitempty"`
}

func raws(hs []policy.HostPattern) []string {
	out := make([]string, 0, len(hs))
	for _, h := range hs {
		out = append(out, h.Raw)
	}
	return out
}

func buildCheck(path string, c *config.Config) checkReport {
	r := checkReport{
		Config: path, Listen: c.Listen, Default: c.Policy.Default.String(), AuditLog: c.AuditLog,
		Agents: []string{}, Warnings: append([]string{}, c.Warnings...), Secrets: []checkSecret{}, OAuth: []checkSecret{}, MCP: []checkMCP{}, Rules: []checkRule{},
	}
	for n := range c.Agents {
		r.Agents = append(r.Agents, n)
	}
	sort.Strings(r.Agents)
	for _, s := range c.Secrets.List() {
		if !s.Dynamic {
			cs := checkSecret{Name: s.Name, Placeholder: s.Placeholder, Hosts: raws(s.Hosts)}
			if store := c.NotRead[s.Name]; store != "" {
				cs.State = "not read from " + store
			}
			r.Secrets = append(r.Secrets, cs)
		}
	}
	for _, o := range c.OAuth {
		state := "signed in"
		if _, err := oauth.LoadGrant(grantsDir(c), o.Name); err != nil {
			state = "not signed in (kryptcode login" + configFlag(path) + " " + o.Name + ")"
			if !errors.Is(err, oauth.ErrNoGrant) {
				state = err.Error()
			}
		}
		r.OAuth = append(r.OAuth, checkSecret{Name: o.Name, Placeholder: o.Placeholder, Hosts: raws(o.ResourceHosts), DPoP: o.DPoP, State: state})
	}
	for _, m := range c.MCP {
		cm := checkMCP{Name: m.Name, URL: m.URL, Default: m.Default.String(), HideDenied: m.HideDenied, Tools: []checkRule{}}
		for _, t := range m.Rules {
			cm.Tools = append(cm.Tools, checkRule{Action: t.Action.String(), Name: t.Name, Tools: t.Tools, Agents: t.Agents})
		}
		r.MCP = append(r.MCP, cm)
	}
	for _, p := range c.Policy.Rules {
		r.Rules = append(r.Rules, checkRule{Action: p.Action.String(), Name: p.Name, Hosts: raws(p.Hosts), Methods: p.Methods, Paths: p.Paths, Agents: p.Agents})
	}
	return r
}

func cmdCheck(args []string) error {
	fs, path := flags("check")
	asJSON := fs.Bool("json", false, "print the result as JSON")
	readKeys := fs.Bool("read-keys", false, "also read the keys in the keychain, which may ask you to approve")
	if err := parse(fs, args); err != nil {
		return err
	}
	// No prompt, and no approval that something else could use, without
	// being told to read.
	o := config.Options{Getenv: os.Getenv, CheckStores: true}
	if *readKeys {
		o.CheckStores, o.Reading = false, sayReading
	}
	var c *config.Config
	var err error
	if *asJSON {
		c, err = readConfig(*path, o) // warnings go in the JSON, not stderr
		if configGone(*path, err) {
			err = missingConfig(*path)
		}
	} else {
		c, err = loadWith(*path, o)
	}
	if err != nil {
		return err
	}
	r := buildCheck(*path, c)
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}
	fmt.Printf("Config OK: %s\n", r.Config)
	fmt.Printf("Listen: %s   default: %s   audit log: %s\n", r.Listen, r.Default, r.AuditLog)
	if len(r.Agents) > 0 {
		fmt.Printf("Agents: %s\n", strings.Join(r.Agents, ", "))
	}
	fmt.Println("Secrets:")
	for _, s := range r.Secrets {
		state := ""
		if s.State != "" {
			state = "; " + s.State
		}
		fmt.Printf("  %-14s placeholder %-28s only to %s%s\n", s.Name, s.Placeholder, strings.Join(s.Hosts, ", "), state)
	}
	if len(c.NotRead) > 0 {
		fmt.Println("  To test reading the keys too: kryptcode check --read-keys")
	}
	if len(r.OAuth) > 0 {
		fmt.Println("OAuth connections:")
		for _, o := range r.OAuth {
			fmt.Printf("  %-14s placeholder %-28s only to %s; dpop %s; %s\n", o.Name, o.Placeholder, strings.Join(o.Hosts, ", "), o.DPoP, o.State)
		}
	}
	if len(r.MCP) > 0 {
		fmt.Println("MCP servers (tool rules, first match wins):")
		for _, m := range r.MCP {
			hide := ""
			if m.HideDenied {
				hide = "; denied tools hidden from tool lists"
			}
			fmt.Printf("  %-14s %s; other tools: %s%s\n", m.Name, m.URL, m.Default, hide)
			for _, t := range m.Tools {
				who := ""
				if len(t.Agents) > 0 {
					who = " for " + strings.Join(t.Agents, ",")
				}
				fmt.Printf("    %-5s %-20s %s%s\n", t.Action, t.Name, strings.Join(t.Tools, ", "), who)
			}
		}
	}
	fmt.Println("Rules (first match wins):")
	for _, p := range r.Rules {
		extra := ""
		if len(p.Methods) > 0 {
			extra += " methods " + strings.Join(p.Methods, ",")
		}
		if len(p.Paths) > 0 {
			extra += " paths " + strings.Join(p.Paths, ",")
		}
		if len(p.Agents) > 0 {
			extra += " agents " + strings.Join(p.Agents, ",")
		}
		fmt.Printf("  %-5s %-20s %s%s\n", p.Action, p.Name, strings.Join(p.Hosts, ", "), extra)
	}
	return nil
}

func cmdCA(args []string) error {
	fs, path := flags("ca")
	if err := parse(fs, args); err != nil {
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
	if err := parse(fs, args); err != nil {
		return err
	}
	if err := closeAll(filepath.Dir(*path), filepath.Base(*path)); err != nil {
		return err
	}
	c, err := load(*path)
	if err != nil {
		return err
	}
	caDir := filepath.Dir(*path)
	if !sameFolder(caDir, c.Home) {
		if err := closeAll(c.Home, ""); err != nil {
			return err
		}
	}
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
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	allowCtrlC()
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigs)
	go func() {
		select {
		case <-sigs:
		case <-ctx.Done():
			return
		}
		signal.Stop(sigs) // a second Ctrl-C quits at once
		fmt.Fprintf(os.Stderr, "\nkryptcode: stopping; open requests get up to %s to finish (Ctrl-C again to quit now)\n", proxy.ShutdownGrace)
		cancel()
	}()
	ln, err := new(net.ListenConfig).Listen(ctx, "tcp", c.Listen)
	if err != nil {
		return err
	}
	logger := log.New(os.Stderr, "kryptcode: ", log.LstdFlags)
	if ca.NoSystemRoots() {
		logger.Print(noRoots)
	}
	if soon := ca.ExpiresSoon(authority.Cert, time.Now()); soon != "" {
		logger.Print(soon)
	}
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
	srv := proxy.New(proxy.Options{Config: c, CA: authority, Audit: al, Logger: logger, Hooks: hooks, Exposed: exposedCheck(c)})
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
	dir, err := filepath.Abs(filepath.Dir(c.Path)) // the agent may change folder
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(ca.CertPath(dir)); err != nil {
		return nil, fmt.Errorf("no CA yet; run: kryptcode init")
	}
	bundle := asciiName(filepath.Join(dir, "ca-bundle.pem"))
	u := &url.URL{Scheme: "http", Host: dialAddr(c.Listen)}
	if ag.Token != "" {
		u.User = url.UserPassword(agent, ag.Token)
	} else {
		u.User = url.User(agent)
	}
	p := u.String()
	env := map[string]string{
		"HTTPS_PROXY": p, "https_proxy": p, "HTTP_PROXY": p, "http_proxy": p, "ALL_PROXY": p, "all_proxy": p,
		"NO_PROXY": "localhost,127.0.0.1,::1", "no_proxy": "localhost,127.0.0.1,::1",
		"NODE_EXTRA_CA_CERTS":  asciiName(ca.CertPath(dir)),
		"NODE_USE_ENV_PROXY":   "1",
		"SSL_CERT_FILE":        bundle,
		"CODEX_CA_CERTIFICATE": bundle,
		"REQUESTS_CA_BUNDLE":   bundle,
		"CURL_CA_BUNDLE":       bundle,
		"GIT_SSL_CAINFO":       bundle,
		"KRYPTCODE_AGENT":      agent,
	}
	// So that kryptcode status, run by the agent, checks against the same
	// config. Only needed when it is not where status looks by itself.
	if abs, err := filepath.Abs(c.Path); err == nil && abs != homeConfigPath() {
		env["KRYPTCODE_CONFIG"] = abs
	}
	if needCurlHome {
		home, err := writeCurlHome(dir, bundle)
		if err != nil {
			return nil, err
		}
		env["CURL_HOME"] = home
		trustForGit(env, os.Getenv)
	}
	for _, s := range c.Secrets.List() {
		for _, e := range s.ExportAs {
			env[e] = s.Placeholder
		}
	}
	return env, nil
}

// dialAddr turns the listen address into one a local client can connect to:
// an empty or unspecified host (":8787", "0.0.0.0:8787") becomes loopback.
func dialAddr(listen string) string {
	h, p, err := net.SplitHostPort(listen)
	if err != nil {
		return listen
	}
	switch ip := net.ParseIP(h); {
	case h == "" || (ip != nil && ip.To4() != nil && ip.IsUnspecified()):
		h = "127.0.0.1"
	case ip != nil && ip.IsUnspecified():
		h = "::1"
	}
	return net.JoinHostPort(h, p)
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
	if err := parse(fs, args); err != nil {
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
	_, drop := childEnv(c, env, *agent, os.Environ(), os.Getenv)
	for _, d := range drop {
		fmt.Printf("unset %s\n", d.name)
		if d.why != "KryptCode reads a credential from it" {
			fmt.Fprintf(os.Stderr, "kryptcode: unsetting %s: %s\n", d.name, d.why)
		}
	}
	for _, k := range keys {
		fmt.Printf("export %s=%s\n", k, shellQuote(env[k]))
	}
	if strings.Contains(*agent, "codex") {
		fmt.Fprintln(os.Stderr, "kryptcode: start Codex with codex --no-daemon, or it may join a background server that runs without KryptCode (kryptcode exec adds this itself)")
	}
	return nil
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// bypassVars are proxy settings some tools read before (or instead of)
// HTTPS_PROXY. They could send traffic around KryptCode, so exec removes
// them and env unsets them. Compared in lower case.
var bypassVars = map[string]bool{
	"npm_config_proxy": true, "npm_config_https_proxy": true, "npm_config_http_proxy": true, "npm_config_noproxy": true,
	"yarn_proxy": true, "yarn_https_proxy": true, "yarn_http_proxy": true,
	"global_agent_http_proxy": true, "global_agent_https_proxy": true, "global_agent_no_proxy": true,
	"socks_proxy": true, "socks5_proxy": true,
	"pip_proxy": true, "cargo_http_proxy": true, "bundle_http_proxy": true, "bundle_https_proxy": true,
	"git_proxy_command": true,
}

// dropped is a variable kept from the agent, and why (never its value).
type dropped struct{ name, why string }

// childEnv is the current environment with the agent settings applied and
// KryptCode's own credentials removed: every from_env secret, agent token
// and OAuth client secret variable, any other variable whose value contains
// a real secret (read from the environment and from_file files the way
// kryptcode run reads them), and proxy settings that could route around
// KryptCode. It also returns what was removed, by name, for a warning.
func childEnv(c *config.Config, set map[string]string, agent string, environ []string, getenv func(string) string) ([]string, []dropped) {
	private, taken := map[string]bool{}, map[string]bool{}
	for _, k := range c.PrivateEnv {
		private[config.EnvKey(k)] = true
	}
	for _, s := range c.Secrets.List() {
		if s.FromEnv != "" {
			private[config.EnvKey(s.FromEnv)] = true
		}
	}
	for k := range set {
		taken[config.EnvKey(k)] = true
	}
	vals := c.PrivateValues(getenv, agent)
	var out []string
	var drop []dropped
	for _, kv := range environ {
		k, v, _ := strings.Cut(kv, "=")
		if _, override := set[k]; override {
			continue
		}
		why := ""
		switch {
		case private[config.EnvKey(k)]:
			why = "KryptCode reads a credential from it"
		case opensVault(k):
			why = "it opens 1Password"
		case bypassVars[strings.ToLower(k)]:
			why = "proxy setting that could bypass KryptCode"
		case taken[config.EnvKey(k)]: // on Windows, only one of them reaches the agent
			why = "KryptCode sets this variable itself, and Windows does not tell upper and lower case apart"
		default:
			for _, pv := range vals {
				if strings.Contains(v, pv.Value) {
					why = "it holds the real value of the " + pv.Label
					break
				}
			}
		}
		if why != "" {
			drop = append(drop, dropped{k, why})
			continue
		}
		out = append(out, kv)
	}
	for k, v := range set {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	sort.Slice(drop, func(i, j int) bool { return drop[i].name < drop[j].name })
	return out, drop
}

func cmdExec(args []string) error {
	fs, path := flags("exec")
	agent := fs.String("agent", "", "agent name from the config")
	locked := fs.Bool("lock", false, "let the agent reach the network only through KryptCode and hide KryptCode's files from it (Linux, macOS)")
	ports := portList{}
	fs.Var(&ports, "lock-allow-port", "with --lock, a `PORT` on this machine's localhost that the agent may also reach (can be repeated)")
	if err := parse(fs, args); err != nil {
		return err
	}
	rest := fs.Args()
	if *agent == "" || len(rest) == 0 {
		return fmt.Errorf("usage: kryptcode exec --agent NAME [--lock] -- COMMAND [ARGS...]")
	}
	if len(ports) > 0 && !*locked {
		return fmt.Errorf("--lock-allow-port only means something with --lock")
	}
	c, err := loadAgentSide(*path)
	if err != nil {
		return err
	}
	env, err := agentEnv(c, *agent)
	if err != nil {
		return err
	}
	ask := knows
	if *locked {
		if err := insideLock(env); err != nil {
			return err
		}
		ask = knowsLocked(c)
	}
	child, drop := childEnv(c, env, *agent, os.Environ(), os.Getenv)
	rest, note, err := ownProcess(rest, child, ask)
	if err != nil {
		return err
	}
	if note != "" {
		fmt.Fprintln(os.Stderr, "kryptcode:", note)
	}
	cmd, err := agentCommand(context.Background(), rest[0], rest[1:]...)
	if err != nil {
		return err
	}
	cmd.Env = child
	start := func() error {
		return lock.WithoutPathPermission(cmd.Start, func(err error) {
			fmt.Fprintln(os.Stderr, "kryptcode: the agent keeps this system's permission to create user namespaces, which the AppArmor profile gives kryptcode:", err)
		})
	}
	if *locked {
		if err := checkPlace(); err != nil {
			return notStarted(err)
		}
		l, err := newLock(c, rest, child, ports)
		if err != nil {
			return notStarted(err)
		}
		defer l.Close()
		cmd, start = l.Cmd, l.Start
	}
	for _, d := range drop {
		if d.why != "KryptCode reads a credential from it" {
			fmt.Fprintf(os.Stderr, "kryptcode: not passing %s to the agent: %s\n", d.name, d.why)
		}
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	// Catch (not ignore) these signals: an ignored signal stays ignored in
	// the child, while a caught one is reset to its default there. Ctrl-C
	// reaches the agent from the terminal, as it shares the process group;
	// SIGTERM and SIGHUP sent to exec alone are passed on to the agent.
	allowCtrlC() // before Start: the agent inherits it
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	if *locked {
		// Ctrl-\ is for the agent. Without the lock it may outlive exec.
		signal.Notify(sigs, syscall.SIGQUIT)
	}
	defer signal.Stop(sigs)
	if err := start(); err != nil {
		if *locked {
			return notStarted(err)
		}
		return err
	}
	if *locked {
		fmt.Fprintln(os.Stderr, "kryptcode: lock on: the agent reaches the network only through KryptCode, and cannot see KryptCode's files")
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case sig := <-sigs:
				if sig != os.Interrupt && sig != syscall.SIGQUIT {
					_ = cmd.Process.Signal(sig) // the agent may already be gone
				}
			case <-done:
				return
			}
		}
	}()
	if err := cmd.Wait(); err != nil {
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
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: kryptcode login NAME")
	}
	c, err := loadForSignIn(*path, fs.Arg(0))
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
		openBrowser(u, credentialVars(c))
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
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: kryptcode logout NAME")
	}
	c, err := loadForSignIn(*path, fs.Arg(0))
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
	// A running gateway may put a newer refresh token there at any time.
	for ended := ""; ; {
		tok, kind := g.RefreshToken, "refresh token"
		if tok == "" {
			tok, kind = g.AccessToken, "access token"
		}
		if tok == ended {
			break
		}
		switch err := conn.Client.Revoke(context.Background(), tok); {
		case err == nil:
			revoked = "The provider revoked the " + kind + "."
		case !errors.Is(err, oauth.ErrNoRevocation):
			return fmt.Errorf("revoking at the provider failed, the sign-in is kept so you can retry: %w", err)
		}
		ended = tok
		if g, err = oauth.LoadGrant(grantsDir(c), oc.Name); err != nil {
			break
		}
	}
	if err := os.Remove(filepath.Join(grantsDir(c), oc.Name+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	fmt.Printf("Removed the saved sign-in for %s. %s A running kryptcode run stops using it too.\n", oc.Name, revoked)
	return nil
}

// openBrowser tries the platform's opener; failure is fine, the link is
// printed. A browser that it starts keeps the environment for as long as it
// runs, so the variables that hold KryptCode's credentials are left out.
func openBrowser(u string, secret func(name string) bool) {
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
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); !secret(name) {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	_ = cmd.Start() // the link is printed too, so a failure here is fine
}
