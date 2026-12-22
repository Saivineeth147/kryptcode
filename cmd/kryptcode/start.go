// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"
)

// Some agents hand their work to a background process shared by all their
// sessions, and join one that is already running. It keeps the environment it
// was first started with: if that was without KryptCode, the session gets real
// keys and none of the rules, although exec set everything up. So exec makes
// such an agent run on its own, and refuses a start it cannot make safe.
type sharedMode struct {
	agent string   // for messages
	bins  []string // the program's names
	pkg   string   // its npm package
	off   string   // the option that makes it run on its own
	since string   // the first version with that option
	on    string   // the option that connects it to a shared process
	why   string   // what is wrong with on, and what to do

	command *regexp.Regexp // finds it as a command in a line of shell
}

var sharedModes = []sharedMode{
	{
		"Codex",
		[]string{"codex"},
		"@openai/codex", "--no-daemon", "0.156", "--remote",
		"Codex with --remote works on the server it connects to, with that server's keys, so exec cannot protect it. " +
			"Start the server through KryptCode (kryptcode exec --agent NAME -- codex app-server ...) and connect to it with plain codex --remote",
		asCommand(`codex|@openai/codex(?:@[^\s"']+)?`),
	},
	{
		"Grok",
		[]string{"grok", "gork"},
		"@xai-official/grok", "--no-leader", "", "--leader",
		"Grok with --leader works in a shared process that may have been started without KryptCode, so exec cannot protect it. Leave --leader out",
		asCommand(`grok|gork|@xai-official/grok(?:@[^\s"']+)?`),
	},
}

// runners start the command given to them as separate arguments and pass on
// what follows it.
var runners = []string{"env", "npx", "bunx", "pnpx", "pnpm", "yarn", "bun", "nohup", "nice", "ionice", "time", "timeout", "gtimeout", "stdbuf", "setsid", "sudo", "doas", "caffeinate", "node", "mise", "volta", "fnm", "asdf", "winpty"}

// opaque programs take a whole command line as text, or keep options for
// themselves, so nothing can be added to a command inside them.
var opaque = []string{"sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "powershell", "pwsh", "npm"}

// ownProcess returns argv changed so that the agent does not join a shared
// background process, a note for the user, and an error when it would and
// that cannot be prevented. env is the agent's environment.
func ownProcess(argv, env []string) ([]string, string, error) {
	if err := museNetwork(argv); err != nil {
		return nil, "", err
	}
	for _, m := range sharedModes {
		bin, i := program(argv[0]), 0
		if slices.Contains(runners, bin) {
			i = slices.IndexFunc(argv, m.isAgent)
		}
		before := argv[:max(i, 0)]
		if i < 0 {
			before = argv
		}
		switch {
		case slices.Contains(m.bins, bin):
		case slices.Contains(opaque, bin), slices.ContainsFunc(before, func(a string) bool { return slices.Contains(opaque, program(a)) }):
			if m.unsafeText(strings.Join(argv, " ")) {
				return nil, "", fmt.Errorf("%s may join a shared background process that runs without KryptCode, and exec cannot add %s inside this command. Add it there yourself: %s %s", m.agent, m.off, m.bins[0], m.off)
			}
			continue
		case i <= 0:
			continue
		}
		return m.apply(argv, i, env)
	}
	return argv, "", nil
}

func (m sharedMode) apply(argv []string, i int, env []string) ([]string, string, error) {
	args := argv[i+1:]
	if end := slices.Index(args, "--"); end >= 0 {
		args = args[:end]
	}
	if slices.ContainsFunc(args, func(a string) bool { return a == m.on || strings.HasPrefix(a, m.on+"=") }) {
		return nil, "", errors.New(m.why)
	}
	if slices.Contains(args, m.off) {
		return argv, "", nil
	}
	if m.off == "--no-daemon" {
		switch sub, next := codexCommand(args); {
		case slices.Contains([]string{"exec", "e", "login", "logout", "mcp", "plugin", "completion", "update", "doctor", "sandbox", "debug", "features", "help", "-h", "--help", "-V", "--version"}, sub),
			sub == "app-server" && next != "daemon":
			return argv, "", nil // none of these joins the background server
		case sub == "queue" || sub == "remote-control" || sub == "app-server":
			return argv, "this works with Codex's background server. If that is already running, it keeps the environment it was started with, KryptCode or not. To be sure: codex app-server daemon stop, then start it through kryptcode exec", nil
		}
	}
	note := fmt.Sprintf("starting %s with %s, so that it cannot join a shared background process that runs without KryptCode", m.agent, m.off)
	if i > 0 {
		// Asking would run the wrapper twice, and npx may install things.
		if m.since != "" {
			note += " (needs " + m.agent + " " + m.since + " or later)"
		}
	} else if !m.knowsOff(argv[0], env) {
		if s := codexServer(env); m.off == "--no-daemon" && s != "" {
			return nil, "", fmt.Errorf("a Codex background server is running (%s), and this version of Codex would join it, outside KryptCode. Quit every Codex session or update Codex to %s or later, then try again", s, m.since)
		}
		return argv, "", nil
	}
	return slices.Insert(slices.Clone(argv), i+1, m.off), note, nil
}

// museNetwork refuses to start Muse Code without a choice about its sandbox.
// By default the sandbox gives commands a proxy of its own, which goes straight
// to the internet: KryptCode's rules and log would miss everything they send.
func museNetwork(argv []string) error {
	isMuse := func(a string) bool { return program(a) == "muse" }
	i := slices.IndexFunc(argv, isMuse)
	if i < 0 || i > 0 && !slices.Contains(runners, program(argv[0])) {
		return nil
	}
	args := argv[i+1:]
	for n, a := range args {
		if a == "--" {
			break
		}
		if slices.Contains([]string{"--sandbox-network", "--disable-sandbox", "--yolo"}, a) || strings.HasPrefix(a, "--sandbox-network=") ||
			n == 0 && slices.Contains([]string{"-h", "--help", "-V", "--version", "auth", "config", "export", "init", "login", "logout", "mcp", "model-profile", "plugins", "sandbox", "schema", "sessions", "skills", "trace", "usage", "voice"}, a) {
			return nil
		}
	}
	return errors.New("by default, the sandbox of Muse Code sends what commands do on the network past KryptCode. Choose one: " +
		"muse --sandbox-network enabled (they go through KryptCode and its rules; Muse stops asking per destination) or " +
		"muse --sandbox-network proxy-only (only Muse's own requests go through KryptCode)")
}

// knowsOff asks the agent whether it has the option. Only a clear no counts
// as one: otherwise the option is added, and at worst the agent refuses it.
func (m sharedMode) knowsOff(bin string, env []string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, m.off, "--version") //nolint:gosec // the agent that exec is about to run
	cmd.Env = env
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	var ee *exec.ExitError
	return !errors.As(err, &ee) || ctx.Err() != nil || ee.ExitCode() != 2 // 2: usage error
}

// codexServer returns the control socket of a Codex background server that is
// running, or may be.
func codexServer(env []string) string {
	home := lookup(env, "CODEX_HOME")
	if home == "" {
		user := "HOME"
		if runtime.GOOS == "windows" {
			user = "USERPROFILE"
		}
		home = filepath.Join(lookup(env, user), ".codex")
	}
	s := filepath.Join(home, "app-server-control", "app-server-control.sock")
	if _, err := os.Lstat(s); err != nil {
		return ""
	}
	d := net.Dialer{Timeout: time.Second}
	conn, err := d.DialContext(context.Background(), "unix", s)
	if err == nil {
		_ = conn.Close()
		return s
	}
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.Errno(10061)) { // 10061: Windows' own number
		return "" // left behind by a server that has ended
	}
	return s
}

func lookup(env []string, name string) string {
	v := ""
	for _, kv := range env {
		if k, val, ok := strings.Cut(kv, "="); ok && k == name {
			v = val
		}
	}
	return v
}

// codexCommand returns Codex's subcommand, or its first option that ends the
// run, and the argument after it. With an option it does not know it gives up
// and returns nothing, which means an interactive start.
func codexCommand(args []string) (string, string) {
	withValue := []string{"-c", "--config", "--enable", "--disable", "--env", "-m", "--model", "--local-provider", "-p", "--profile", "-s", "--sandbox", "-C", "--cd", "--add-dir", "-a", "--ask-for-approval"}
	alone := []string{"--strict-config", "--oss", "--search", "--worktree", "--no-alt-screen", "--approve-for-me", "--dangerously-bypass-approvals-and-sandbox", "--dangerously-bypass-hook-trust"}
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case slices.Contains(withValue, a):
			i++
		case slices.Contains(alone, a), strings.HasPrefix(a, "--") && strings.Contains(a, "="):
		case strings.HasPrefix(a, "-") && !slices.Contains([]string{"-h", "--help", "-V", "--version"}, a):
			return "", ""
		case i+1 < len(args):
			return a, args[i+1]
		default:
			return a, ""
		}
	}
	return "", ""
}

// program is the name a command goes by, without its folder and Windows ending.
func program(arg string) string {
	name := strings.ToLower(arg[strings.LastIndexAny(arg, `/\`)+1:])
	for _, ext := range []string{".exe", ".cmd", ".bat", ".ps1", ".js"} {
		name = strings.TrimSuffix(name, ext)
	}
	return name
}

func (m sharedMode) isAgent(arg string) bool {
	return slices.Contains(m.bins, program(arg)) || arg == m.pkg || strings.HasPrefix(arg, m.pkg+"@")
}

// unsafeText looks for the agent as a command in a command line (not as a word
// in, say, a prompt), started without the option.
func (m sharedMode) unsafeText(line string) bool {
	for _, hit := range m.command.FindAllStringSubmatch(line, -1) {
		args := strings.Fields(strings.Trim(hit[1], "\"' "))
		sub, _ := codexCommand(args)
		if !slices.Contains(args, m.off) && (m.off != "--no-daemon" || sub != "exec" && sub != "e") {
			return true
		}
	}
	return false
}

func asCommand(names string) *regexp.Regexp {
	return regexp.MustCompile("(?i)" +
		"(?:^|[;&|({`\\n]|\\s(?:-\\w*c|/c|/k|-command)\\s|\\b(?:exec|x|command|npx|bunx|dlx|env|sudo|nohup|time|then|do|else)\\s)" + // where a command starts
		// then perhaps options, settings for its environment and a folder
		"\\s*(?:-\\S*\\s+)*[\"']?(?:\\w+=\\S*\\s+)*(?:[^\\s;&|\"']*[/\\\\])?" +
		"(?:" + names + ")(?:\\.exe|\\.cmd|\\.ps1)?[\"']*" +
		"([ \\t][^;&|)\\n]*|$|[;&|)\\n])")
}
