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
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/config"
)

// Some agents can work outside the environment that exec prepares. Codex and
// Grok can hand a session to a background process shared by all their sessions,
// which keeps the environment it was first started with: if that was without
// KryptCode, the session gets real keys and none of the rules. Muse's sandbox
// gives commands a proxy that goes past KryptCode. So exec adds the option that
// prevents it where the agent is the command itself, and refuses a start that
// it cannot make safe. It never adds anything behind another program, because
// it cannot know that the option would reach the agent.
type hazard struct {
	name    string
	bins    []string                   // the program's names
	pkg     string                     // its npm package
	add     string                     // the option exec adds; empty if the user has to choose
	safe    func(args []string) bool   // whether the agent stays inside, started with these arguments
	refuse  func(args []string) string // why no option helps, or nothing
	problem string                     // what may happen, and what to add
	newer   bool                       // older versions have neither the option nor the shared process
	file    *regexp.Regexp             // files that are the agent under another name
}

var hazards = []hazard{
	{
		name: "Claude Code", bins: []string{"claude"}, pkg: "@anthropic-ai/claude-code",
		safe: func([]string) bool { return true }, refuse: claudeBackground,
		file: regexp.MustCompile(`(?i)[/\\](?:@anthropic-ai[/\\]claude-code[/\\](?:bin[/\\])?[^/\\]+\.(?:[cm]?js|exe)|claude[/\\]versions[/\\][^/\\]+)$`),
	},
	{
		name: "OpenCode", bins: []string{"opencode", "opencode2"}, pkg: "@opencode/cli", add: "--standalone",
		safe: openCodeSafe, refuse: openCodeRemote, newer: true,
		problem: "OpenCode 2 may join a background server that runs without KryptCode. Add --standalone right after opencode",
	},
	{
		name: "Codex", bins: []string{"codex"}, pkg: "@openai/codex", add: "--no-daemon",
		safe: codexSafe, refuse: codexRemote,
		problem: "Codex may join a background server that runs without KryptCode. Add --no-daemon right after codex (Codex 0.156 or later)",
	},
	{
		name: "Grok", bins: []string{"grok", "gork"}, pkg: "@xai-official/grok", add: "--no-leader",
		safe: func(args []string) bool { return slices.Contains(options(args), "--no-leader") || asksInfo(args) },
		refuse: func(args []string) string {
			if hasOption(args, "--leader") {
				return "Grok with --leader works in a shared process that may have been started without KryptCode, so exec cannot protect it. Leave --leader out"
			}
			return ""
		},
		problem: "Grok may work in a shared process that runs without KryptCode. Add --no-leader right after grok",
	},
	{
		name: "Muse Code", bins: []string{"muse"},
		safe: museSafe, refuse: func([]string) string { return "" },
		problem: "by default, the sandbox of Muse Code sends what commands do on the network past KryptCode. Choose one: " +
			"muse --sandbox-network enabled (they go through KryptCode and its rules; Muse stops asking per destination) or " +
			"muse --sandbox-network proxy-only (only Muse's own requests go through KryptCode)",
	},
}

// inert programs never start a program named in their arguments: there, the
// name is a prompt, a file or a search term. The agents among them are looked
// at above when they are hazards themselves.
var inert = []string{
	"claude", "codex", "copilot", "gemini", "grok", "gork", "muse", "openclaw", "opencode", "kryptcode", // kryptcode exec looks for itself
	"[", "[[", "case", "cat", "cd", "chmod", "chown", "code", "cp", "curl", "diff", "echo", "export", "file", "for", "gh", "git", "grep", "head",
	"jq", "kill", "killall", "less", "ln", "ls", "man", "mkdir", "mv", "nano", "nvim", "pgrep", "pkill", "printf", "rg", "rm", "sed", "stat",
	"tail", "tar", "tee", "test", "touch", "type", "vi", "vim", "wget", "which",
}

// ownProcess returns argv changed so that the agent stays in the environment
// exec gives it, a note for the user when it was, and an error when it might
// not and that cannot be prevented. env is the agent's environment, and ask
// tells whether an agent has an option.
func ownProcess(argv, env []string, ask optionCheck) ([]string, string, error) {
	for _, h := range hazards {
		if h.isCommand(argv[0]) {
			return h.direct(argv, env, ask)
		}
	}
	for _, h := range hazards {
		why := h.start(argv)
		if why != "" && h.newer && !ask(h.bins[0], h.add, env) {
			h.safe = func([]string) bool { return true }
			why = h.start(argv)
		}
		if why != "" {
			return nil, "", errors.New(why)
		}
	}
	return argv, "", nil
}

// direct handles a start where the agent is the command itself.
func (h hazard) direct(argv, env []string, ask optionCheck) ([]string, string, error) {
	args := argv[1:]
	if why := h.refuse(args); why != "" {
		return nil, "", errors.New(why)
	}
	if h.safe(args) {
		return argv, "", nil
	}
	if h.add == "" {
		return nil, "", errors.New(h.problem)
	}
	if h.add == "--no-daemon" {
		if sub, _ := codexCommand(args); sub == "queue" || sub == "remote-control" || sub == "app-server" {
			return argv, "this works with Codex's background server. If that is already running, it keeps the environment it was started with, KryptCode or not. To be sure: codex app-server daemon stop, then start it through kryptcode exec", nil
		}
	}
	if !ask(argv[0], h.add, env) {
		if h.add != "--no-daemon" {
			return argv, "", nil // too old to have the shared process
		}
		if s := codexServer(env); s != "" {
			return nil, "", fmt.Errorf("a Codex background server is running or cannot be ruled out (%s), and this version of Codex would join it, outside KryptCode. Update Codex to 0.156 or later, or quit every Codex session, then try again", s)
		}
		return argv, "", nil
	}
	note := fmt.Sprintf("starting %s with %s, so that it cannot join a shared background process that runs without KryptCode", h.name, h.add)
	return slices.Insert(slices.Clone(argv), 1, h.add), note, nil
}

// check says what is wrong with a start of the agent with these arguments.
func (h hazard) check(args []string) string {
	if why := h.refuse(args); why != "" {
		return why
	}
	if !h.safe(args) {
		return h.problem
	}
	return ""
}

// start does the same for any command, which may start the agent in turn.
func (h hazard) start(argv []string) string {
	switch {
	case h.isCommand(argv[0]):
		return h.check(argv[1:])
	case slices.Contains(inert, program(argv[0])), managesPackages(argv):
		return ""
	}
	for i := 1; i < len(argv); i++ {
		if line, isLine := commandLine(argv, i); isLine {
			for _, words := range splitShell(line) {
				if why := h.start(texts(words)); why != "" {
					return why
				}
				if line == argv[i] && len(argv) > i+2 {
					if full := withParameters(texts(words), argv[i+2:]); full != nil {
						if why := h.start(full); why != "" {
							return why
						}
					}
				}
			}
			if line != argv[i] {
				return "" // it took all that follows
			}
			continue
		}
		if strings.ContainsAny(argv[i], " \t\n") {
			if words := splitShell(argv[i]); len(words) > 0 && h.looksLikeStart(words[0]) {
				if why := h.start(texts(words[0])); why != "" {
					return why
				}
			}
			continue
		}
		if !h.isAgent(argv[i]) || isName(argv, i) {
			continue
		}
		args := argv[i+1:]
		if program(argv[0]) == "npm" {
			// npm keeps options for itself unless a -- comes first.
			if n := slices.Index(argv, "--"); n < 0 {
				args = slices.DeleteFunc(slices.Clone(args), func(a string) bool { return strings.HasPrefix(a, "-") })
			} else if n > i {
				args = slices.Concat(argv[i+1:n], argv[n+1:])
			}
		}
		if why := h.check(args); why != "" {
			return why
		}
	}
	return ""
}

// withParameters fills in the arguments that follow a shell's command line,
// as in sh -c 'claude "$@"' sh attach. It returns nil if there are none in it.
func withParameters(words, args []string) []string {
	var out []string
	used := false
	for _, w := range words {
		switch m := regexp.MustCompile(`^\$(?:([@*1-9])|\{([@*]|[1-9]\d*)\})$`).FindStringSubmatch(w); {
		case m == nil:
			out = append(out, w)
			continue
		case m[1]+m[2] == "@", m[1]+m[2] == "*":
			out = append(out, args...)
		default:
			if n, err := strconv.Atoi(m[1] + m[2]); err == nil && n <= len(args) {
				out = append(out, args[n-1])
			}
		}
		used = true
	}
	if !used || len(out) == 0 {
		return nil
	}
	return out
}

// looksLikeStart tells a command line from a prompt that begins with the
// agent's name, where nothing else says which of them an argument is.
func (h hazard) looksLikeStart(words []word) bool {
	for len(words) > 1 && (strings.HasPrefix(words[0].text, "-") ||
		slices.Contains([]string{"bunx", "command", "env", "exec", "nohup", "npx", "sudo", "time"}, words[0].text)) {
		words = words[1:]
	}
	if !h.isAgent(words[0].text) {
		return false
	}
	return len(words) == 1 || words[1].quoted || strings.HasPrefix(words[1].text, "-") ||
		slices.Contains([]string{"agent", "agents", "app-server", "attach", "exec", "fork", "respawn", "resume", "review"}, words[1].text)
}

// commandLine returns the command line that a shell, or a program that uses
// one, takes from argv[i] on, and whether there is one.
func commandLine(argv []string, i int) (string, bool) {
	bin, before := program(argv[0]), argv[1:i]
	spaced := strings.ContainsAny(argv[i], " \t\n")
	switch bin {
	case "concurrently", "eval", "parallel", "screen", "ssh", "tmux", "watch":
		if spaced {
			return argv[i], true
		}
	case "ash", "bash", "dash", "fish", "ksh", "sh", "zsh":
		if spaced && !slices.ContainsFunc(before, func(a string) bool { return !strings.HasPrefix(a, "-") }) {
			return argv[i], true
		}
	}
	if name, line, ok := strings.Cut(argv[i], "="); ok && slices.Contains([]string{"--call", "--command", "--run"}, name) {
		return line, true
	}
	if len(before) == 0 {
		return "", false
	}
	switch opt := strings.ToLower(argv[i-1]); {
	case opt == "/c", opt == "/k", opt == "-command", opt == "-c" && (bin == "pwsh" || bin == "powershell"):
		return strings.Join(argv[i:], " "), true
	case opt == "--command", opt == "--call", opt == "--run", opt == "-e", argv[i-1] == "-S" && bin == "env", regexp.MustCompile(`^-[a-z]*c$`).MatchString(opt):
		// the program that takes the option; for some, this is no shell's language
		for _, a := range slices.Backward(argv[:i-1]) {
			if !strings.HasPrefix(a, "-") {
				return argv[i], !regexp.MustCompile(`^(?:python|perl|ruby|node|php|awk)`).MatchString(program(a))
			}
		}
	}
	return "", false
}

type word struct {
	text   string
	quoted bool
}

func texts(words []word) []string {
	out := make([]string, len(words))
	for i, w := range words {
		out[i] = w.text
	}
	return out
}

// ansiQuote stands for a quote that opened with $', where \' is a quote mark
// and does not close it.
const ansiQuote = '$'

// splitShell splits a command line into its commands and their words, roughly
// as a shell does. Words that set a variable or only group commands are left
// out in front of a command. A command inside "$(...)" counts as one too.
func splitShell(line string) [][]word {
	var all [][]word
	var words []word
	var w strings.Builder
	in, quoted := false, false // inside a word, which has quotes
	endWord := func() {
		text := w.String()
		skip := len(words) == 0 && (regexp.MustCompile(`^\w+=`).MatchString(text) ||
			!quoted && slices.Contains([]string{"!", "do", "elif", "else", "if", "then", "until", "while", "{", "}"}, text))
		if in && !skip && (text != "" || quoted) {
			words = append(words, word{text, quoted})
		}
		w.Reset()
		in, quoted = false, false
	}
	endCommand := func() {
		endWord()
		if len(words) > 0 {
			all = append(all, words)
		}
		words = nil
	}
	quote := byte(0)
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != '\'' && quote != ansiQuote && (c == '`' || c == '$' && i+1 < len(line) && line[i+1] == '(') {
			if c == '$' {
				i++
			}
			inner := line[i+1:]
			all = append(all, splitShell(inner[:closing(inner, c)])...)
			if quote == 0 {
				in = true
			}
			i += closing(inner, c)
			w.WriteByte('$') // its output, whatever that is
			if i+1 < len(line) {
				i++
			}
			continue
		}
		switch {
		case quote == ansiQuote && c == '\\' && i+1 < len(line):
			i++
			w.WriteByte(line[i])
		case quote != 0:
			if c == quote || c == '\'' && quote == ansiQuote {
				quote = 0
			} else {
				if c == '\\' && quote == '"' && i+1 < len(line) && strings.IndexByte("\"\\$`", line[i+1]) >= 0 {
					i++
				}
				w.WriteByte(line[i])
			}
		case c == '$' && i+1 < len(line) && (line[i+1] == '\'' || line[i+1] == '"'):
			i++
			quote, in, quoted = line[i], true, true
			if quote == '\'' {
				quote = ansiQuote
			}
		case c == '\'' || c == '"':
			quote, in, quoted = c, true, true
		case c == '\\' && i+1 < len(line) && strings.IndexByte(" \t\n\"'\\$`;&|()", line[i+1]) >= 0: // others separate folders on Windows
			i++
			if line[i] != '\n' {
				in = true
				w.WriteByte(line[i])
			}
		case c == ' ' || c == '\t' || c == '\r':
			endWord()
		case strings.IndexByte("\n;&|()", c) >= 0:
			endCommand()
		default:
			in = true
			w.WriteByte(c)
		}
	}
	endCommand()
	return all
}

// closing returns where a command substitution ends that was opened with a
// backquote or $(.
func closing(s string, opened byte) int {
	depth, quote := 0, byte(0)
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && quote != '\'':
			i++
		case opened == '`':
			if c == '`' {
				return i
			}
		case quote != 0:
			if c == quote || c == '\'' && quote == ansiQuote {
				quote = 0
			}
		case c == '$' && i+1 < len(s) && s[i+1] == '\'':
			quote = ansiQuote
			i++
		case c == '\'' || c == '"':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			if depth == 0 {
				return i
			}
			depth--
		}
	}
	return len(s)
}

// isName reports an argument that names something else than a program.
func isName(argv []string, i int) bool {
	names := []string{"-name", "-iname", "--name"}
	if strings.Contains(argv[i], "@") {
		names = append(names, "-p", "--package") // npx -p @openai/codex codex
	}
	if bin := program(argv[0]); bin == "tmux" || bin == "screen" {
		names = append(names, "-s", "-S", "-n", "-t", "-L")
	}
	return slices.Contains(names, argv[i-1])
}

// managesPackages reports npm install -g @openai/codex, brew upgrade codex and
// the like, which only name the package.
func managesPackages(argv []string) bool {
	at := slices.IndexFunc(argv, func(a string) bool {
		return slices.Contains([]string{"apt", "apt-get", "brew", "bun", "choco", "dnf", "npm", "pacman", "pip", "pnpm", "scoop", "uv", "volta", "winget", "yarn"}, program(a))
	})
	if at < 0 {
		return false
	}
	for _, a := range argv[at+1:] {
		if !strings.HasPrefix(a, "-") {
			return slices.Contains([]string{"add", "i", "info", "install", "list", "ls", "outdated", "remove", "rm", "search", "show", "uninstall", "update", "upgrade", "view", "why"}, a)
		}
	}
	return false
}

// isCommand reports whether a command is the agent itself.
func (h hazard) isCommand(name string) bool {
	return slices.Contains(h.bins, program(name)) || h.file != nil && h.file.MatchString(name)
}

// isAgent reports whether an argument names the agent's program or package. A
// folder or an ordinary file of that name is neither.
func (h hazard) isAgent(arg string) bool {
	if h.pkg != "" && (arg == h.pkg || strings.HasPrefix(arg, h.pkg+"@")) || h.file != nil && h.file.MatchString(arg) {
		return true
	}
	if !slices.Contains(h.bins, program(arg)) || strings.HasPrefix(arg, "-") || strings.Contains(arg, "=") || strings.Contains(arg, "://") {
		return false
	}
	if !strings.ContainsAny(arg, `/\`) {
		return true
	}
	st, err := os.Stat(arg)
	if err != nil {
		// openai/codex is a repository; /usr/bin/codex may be in a container.
		return filepath.IsAbs(arg) || strings.ContainsAny(arg[:1], "/.~")
	}
	return !st.IsDir() && (runtime.GOOS == "windows" || st.Mode()&0o111 != 0 || strings.HasSuffix(arg, ".js"))
}

// options returns the arguments before a --, after which nothing is an option.
func options(args []string) []string {
	if end := slices.Index(args, "--"); end >= 0 {
		return args[:end]
	}
	return args
}

func hasOption(args []string, name string) bool {
	return slices.ContainsFunc(options(args), func(a string) bool { return a == name || strings.HasPrefix(a, name+"=") })
}

func asksInfo(args []string) bool {
	return len(args) > 0 && slices.Contains([]string{"-h", "--help", "-V", "--version"}, args[0])
}

func codexSafe(args []string) bool {
	if slices.Contains(options(args), "--no-daemon") || asksInfo(args) {
		return true
	}
	sub, next := codexCommand(options(args))
	return sub == "app-server" && next != "daemon" ||
		slices.Contains([]string{"exec", "e", "login", "logout", "mcp", "plugin", "completion", "update", "doctor", "sandbox", "debug", "features", "help"}, sub)
}

func codexRemote(args []string) string {
	sub, next := codexCommand(options(args))
	if at := slices.Index(args, "app-server"); sub == "" && at >= 0 && at+1 < len(args) {
		sub, next = args[at], args[at+1] // after an option that codexCommand does not know
	}
	if hasOption(args, "--remote") || sub == "app-server" && next == "proxy" {
		return "Codex with --remote or app-server proxy works on the server it connects to, with that server's keys, so exec cannot protect it. " +
			"Start the server through KryptCode (kryptcode exec --agent NAME -- codex app-server ...) and connect to it without kryptcode exec"
	}
	return ""
}

// claudeBackground refuses what Claude Code hands to a process of its own that
// serves all sessions of the user and may have been started without KryptCode.
// No option keeps such a session in the environment exec gives it.
func claudeBackground(args []string) string {
	const instead = ", or put the lines of kryptcode env in the env block of ~/.claude/settings.json: https://kryptcode.com/docs/agents/claude-code"
	switch {
	case hasOption(args, "--bg"), hasOption(args, "--background"), claudeSessions(args):
		return "background sessions of Claude Code (--bg, claude agents, attach, respawn) run in a process that all sessions share and that may have been started without KryptCode, so exec cannot protect them. " +
			"Start an ordinary session" + instead
	case hasOption(args, "--tmux"):
		return "with --tmux, Claude Code runs in the environment of the tmux server, which may have been started without KryptCode, so exec cannot protect it. Leave --tmux out, and start claude in a tmux window yourself" + instead
	case hasOption(args, "--desktop"):
		return "with --desktop, the session runs in the Claude Desktop app, where exec cannot protect it. Leave --desktop out" + instead
	}
	return ""
}

// claudeSessions finds the commands that open or restart background sessions.
// Claude Code takes "agents" after options and even after a --. The others are
// treated the same, wherever they stand. After --print a word is the prompt,
// and after some options it is a name.
func claudeSessions(args []string) bool {
	prints := hasOption(args, "--print") || hasOption(args, "-p")
	for i, a := range args {
		if slices.Contains([]string{"agents", "attach", "respawn"}, a) &&
			(i == 0 || !prints && !slices.Contains([]string{"-n", "--name", "--agent"}, args[i-1])) {
			return true
		}
	}
	return false
}

func openCodeSafe(args []string) bool {
	return slices.Contains(options(args), "--standalone") || asksInfo(args) ||
		len(args) > 0 && slices.Contains([]string{"auth", "completion", "machine", "pair", "reload", "serve", "service", "uninstall", "update", "upgrade", "web"}, args[0])
}

func openCodeRemote(args []string) string {
	if hasOption(args, "--server") || hasOption(args, "--attach") || openCodeAttach(options(args)) {
		return "OpenCode with --server, --attach or attach works on the server it connects to, with that server's keys, so exec cannot protect it. " +
			"Leave it out, or start the server through KryptCode (kryptcode exec --agent opencode -- opencode serve) and connect to it without kryptcode exec"
	}
	return ""
}

// openCodeAttach finds the command "attach", which may come after options. In
// the message for "run" it is a word like any other.
func openCodeAttach(args []string) bool {
	at := slices.Index(args, "attach")
	return at >= 0 && !slices.Contains(args[:at], "run")
}

// museSafe wants a choice that Muse knows: anything else could be another name
// for its default. Without a sandbox, commands keep the proxy exec gave them.
func museSafe(args []string) bool {
	if asksInfo(args) || len(args) > 0 && slices.Contains([]string{"auth", "config", "export", "init", "login", "logout", "mcp", "model-profile", "plugins", "sandbox", "schema", "sessions", "skills", "trace", "usage", "voice"}, args[0]) {
		return true
	}
	args = options(args)
	chosen := slices.Contains(args, "--disable-sandbox") || slices.Contains(args, "--yolo")
	for i, a := range args {
		v, ok := strings.CutPrefix(a, "--sandbox-network=")
		if a == "--sandbox-network" {
			if ok = true; i+1 < len(args) {
				v = args[i+1]
			}
		}
		if ok {
			if !slices.Contains([]string{"enabled", "proxy-only", "restricted"}, v) { // restricted: no network at all
				return false
			}
			chosen = true
		}
	}
	return chosen
}

// optionCheck runs an agent to see whether it has an option.
type optionCheck func(bin, option string, env []string) bool

// knows asks the agent whether it has the option. Only a clear no counts as
// one: otherwise the option is added, and at worst the agent refuses it.
func knows(bin, option string, env []string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd, err := agentCommand(ctx, bin, option, "--version")
	if err != nil {
		return true // the real start will fail the same way and say why
	}
	cmd.Env = env
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	return !isUsageError(err) && !isOpenCode1(bin, out) || ctx.Err() != nil
}

// isOpenCode1 tells OpenCode 1, which does not mind options it does not know
// as long as it only prints its version. It prints the number alone, version 2
// writes "opencode v2.6.7".
func isOpenCode1(bin string, version []byte) bool {
	return program(bin) == "opencode" && regexp.MustCompile(`(?m)^v?[01]\.\d+\.\d+`).Match(version)
}

func isUsageError(err error) bool {
	var ee *exec.ExitError
	return errors.As(err, &ee) && ee.ExitCode() == 2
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
	if runtime.GOOS == "windows" {
		return s // not checked how Codex listens there
	}
	if _, err := os.Lstat(s); err != nil {
		return ""
	}
	d := net.Dialer{Timeout: time.Second}
	conn, err := d.DialContext(context.Background(), "unix", s)
	if err == nil {
		_ = conn.Close()
		return s
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "" // left behind by a server that has ended
	}
	return s
}

func lookup(env []string, name string) string {
	v := ""
	for _, kv := range env {
		if k, val, ok := strings.Cut(kv, "="); ok && config.EnvKey(k) == config.EnvKey(name) {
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
