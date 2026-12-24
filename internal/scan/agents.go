// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"path"
	"regexp"
	"strings"
)

// agentAction describes a GitHub Action that runs an AI agent or model.
type agentAction struct {
	Repo   string // owner/repo (lower case), matched before "@" or a sub path
	Name   string
	Family string // claude, codex, gemini, opencode or other
	// Gated actions refuse to run unless the triggering user has write
	// access, unless an input opens them up.
	Gated bool
	// Tools is false for actions that only call a model and cannot run
	// commands or read files.
	Tools bool
}

var agentActions = []agentAction{
	{"anthropics/claude-code-action", "Claude Code", "claude", true, true},
	{"anthropics/claude-code-base-action", "Claude Code", "claude", false, true},
	{"anthropics/claude-code-security-review", "Claude Code security review", "claude", false, true},
	{"openai/codex-action", "Codex", "codex", true, true},
	{"google-github-actions/run-gemini-cli", "Gemini CLI", "gemini", false, true},
	{"google-gemini/gemini-cli-action", "Gemini CLI", "gemini", false, true},
	{"actions/ai-inference", "GitHub AI Inference", "other", false, false},
	{"qodo-ai/pr-agent", "PR-Agent", "other", false, false},
	{"codium-ai/pr-agent", "PR-Agent", "other", false, false},
	{"coderabbitai/ai-pr-reviewer", "CodeRabbit AI PR reviewer", "other", false, false},
	{"sst/opencode", "OpenCode", "opencode", false, true},
	{"warpdotdev/oz-agent-action", "Warp agent", "other", false, true},
}

// kryptcodeActions are the KryptCode CI action references. A job that
// runs one before the agent keeps real keys out of the agent's reach.
var kryptcodeActions = []string{"saivineeth147/kryptcode/action"}

func usesRepo(uses string) string {
	u := strings.ToLower(strings.TrimSpace(uses))
	if u == "" || strings.HasPrefix(u, "./") || strings.HasPrefix(u, "docker://") {
		return ""
	}
	u, _, _ = strings.Cut(u, "@")
	return u
}

func matchRepo(uses, repo string) bool {
	u := usesRepo(uses)
	return u == repo || strings.HasPrefix(u, repo+"/")
}

func findAgentAction(uses string) *agentAction {
	for i := range agentActions {
		if matchRepo(uses, agentActions[i].Repo) {
			return &agentActions[i]
		}
	}
	return nil
}

func isKryptcodeAction(uses string) bool {
	for _, r := range kryptcodeActions {
		if matchRepo(uses, r) {
			return true
		}
	}
	return false
}

// agentCLI describes an agent command line tool run from a "run:" step.
type agentCLI struct {
	Bin      string   // command name
	Packages []string // npm or pip package names that run it
	Name     string
	Family   string
	// Skip lists first arguments that do not start an agent session.
	Skip []string
	// Need, if set, lists first arguments one of which must be present
	// (for tools whose agent mode is a sub command).
	Need []string
}

var commonSkip = []string{"--version", "-v", "-V", "--help", "-h", "help", "version", "update", "upgrade", "install", "login", "logout", "auth", "config", "mcp", "doctor", "completion"}

var agentCLIs = []agentCLI{
	{Bin: "claude", Packages: []string{"@anthropic-ai/claude-code"}, Name: "Claude Code", Family: "claude", Skip: append([]string{"setup-token", "migrate-installer", "plugin"}, commonSkip...)},
	{Bin: "codex", Packages: []string{"@openai/codex"}, Name: "Codex", Family: "codex", Skip: append([]string{"apply", "sandbox", "debug"}, commonSkip...)},
	{Bin: "gemini", Packages: []string{"@google/gemini-cli"}, Name: "Gemini CLI", Family: "gemini", Skip: append([]string{"extensions"}, commonSkip...)},
	{Bin: "opencode", Packages: []string{"opencode-ai"}, Name: "OpenCode", Family: "opencode", Need: []string{"run"}},
	{Bin: "copilot", Packages: []string{"@github/copilot"}, Name: "Copilot CLI", Family: "copilot", Skip: commonSkip},
	{Bin: "cursor-agent", Name: "Cursor agent", Family: "cursor", Skip: commonSkip},
	{Bin: "aider", Packages: []string{"aider-chat"}, Name: "Aider", Family: "aider", Skip: commonSkip},
	{Bin: "goose", Name: "Goose", Family: "other", Need: []string{"run"}},
	{Bin: "amp", Packages: []string{"@sourcegraph/amp"}, Name: "Amp", Family: "other", Skip: commonSkip},
	{Bin: "qwen", Packages: []string{"@qwen-code/qwen-code"}, Name: "Qwen Code", Family: "gemini", Skip: commonSkip},
	{Bin: "droid", Name: "Factory Droid", Family: "other", Need: []string{"exec"}},
	// awf is the GitHub Agentic Workflows firewall; in a compiled lock it
	// starts the agent engine, with the step's environment unless left
	// out with --exclude-env.
	{Bin: "awf", Name: "Agentic workflow agent (awf)", Family: "other", Skip: commonSkip},
}

// cliCall is an agent command found in a run script.
type cliCall struct {
	CLI  *agentCLI
	Args string // the rest of the command line
	Line int    // line offset inside the script (0 based)
	// CleanEnv is set when "env -i" starts the agent with an empty
	// environment. It doesn't keep secrets from the agent by itself: the
	// agent can read its parent's environment and the runner's files.
	CleanEnv bool
	// OtherUser is set when the agent runs as another user (runuser,
	// setpriv, sudo -u and the like). Whether that user can still reach
	// the job's secrets depends on the runner, which the files don't show.
	OtherUser bool
}

// findCLICalls finds agent commands in a shell script. It skips comments
// and here-document bodies, and only looks at words in command position.
func findCLICalls(script string) []cliCall {
	var out []cliCall
	lines := blankHeredocs(strings.Split(script, "\n"))
	tries := maxOpen
	for i := 0; i < len(lines); i++ {
		if strings.HasPrefix(strings.TrimSpace(lines[i]), "#") {
			continue
		}
		cmd, last := joinCommand(lines, i, &tries)
		out = append(out, callsInLine(cmd, i)...)
		i = last
	}
	return out
}

var entityRe = regexp.MustCompile(`&[A-Za-z]+;|&#\d+;`)

// shellSegments splits a shell line into simple commands at &&, ||, ;,
// |, &, (, ), {, }, $( and backticks, but never inside quotes, so text
// such as a sed pattern or a grep regex is not read as a command. A
// segment that ends in ")" and doesn't follow "(" is a case pattern and
// is dropped.
func shellSegments(line string) []string {
	line = entityRe.ReplaceAllString(line, " ")
	var out []string
	var cur strings.Builder
	var quote byte
	opened := 0 // open ( or $( not yet closed
	flush := func(sep string) {
		seg := cur.String()
		cur.Reset()
		if sep == ")" && opened == 0 && len(strings.Fields(seg)) <= 1 {
			return // case pattern such as "copilot/*)"
		}
		out = append(out, seg)
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != '\'' && quote != ansiQuote {
			// An expression or a variable's braces don't end a command.
			if n := bracedLen(line[i:]); n > 0 {
				cur.WriteString(line[i : i+n])
				i += n - 1
				continue
			}
		}
		if quote == '"' && (c == '`' || c == '$' && i+1 < len(line) && line[i+1] == '(') {
			// Command substitution runs even inside double quotes.
			start := i + 1
			if c == '$' {
				start = i + 2
			}
			end := matchSubst(line, start, c)
			out = append(out, shellSegments(line[start:end])...)
			if end < len(line) {
				i = end
			} else {
				i = len(line)
			}
			continue
		}
		if quote != 0 {
			if c == '\\' && quote != '\'' && i+1 < len(line) {
				cur.WriteByte(c)
				i++
				cur.WriteByte(line[i])
				continue
			}
			if closesQuote(c, quote) {
				quote = 0
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case '\\':
			cur.WriteByte(c)
			if i+1 < len(line) {
				i++
				cur.WriteByte(line[i])
			}
		case '\'', '"':
			quote = c
			cur.WriteByte(c)
		case '#':
			if cur.Len() == 0 || strings.HasSuffix(cur.String(), " ") || strings.HasSuffix(cur.String(), "\t") {
				flush("#")
				nl := strings.IndexByte(line[i:], '\n')
				if nl < 0 {
					return out
				}
				i += nl
				continue
			}
			cur.WriteByte(c)
		case '$':
			if i+1 < len(line) && line[i+1] == '(' {
				flush("$(")
				opened++
				i++
				continue
			}
			cur.WriteByte(c)
			if opensAnsi(line[i:]) {
				quote = ansiQuote
				i++
				cur.WriteByte(line[i])
			}
		case '(':
			flush("(")
			opened++
		case ')':
			flush(")")
			if opened > 0 {
				opened--
			}
		case '&':
			// 2>&1 and &> send output somewhere; they end nothing.
			if i > 0 && (line[i-1] == '>' || line[i-1] == '<') || i+1 < len(line) && line[i+1] == '>' {
				cur.WriteByte(c)
				continue
			}
			flush("&")
		case ';', '|', '{', '}', '`', '\n':
			flush(string(c))
		default:
			cur.WriteByte(c)
		}
	}
	flush("")
	return out
}

// matchSubst finds the end of a command substitution that starts at
// start: the ")" that closes "$(" or the next backtick.
func matchSubst(line string, start int, open byte) int {
	if open == '`' {
		if j := strings.IndexByte(line[start:], '`'); j >= 0 {
			return start + j
		}
		return len(line)
	}
	depth := 1
	var quote byte
	for i := start; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\\' && quote != '\'':
			i++
		case quote != 0:
			if closesQuote(c, quote) {
				quote = 0
			}
		case opensAnsi(line[i:]):
			quote = ansiQuote
			i++
		case c == '\'' || c == '"':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return len(line)
}

func callsInLine(line string, lineNo int) []cliCall {
	t := strings.TrimSpace(line)
	if t == "" || strings.HasPrefix(t, "#") {
		return nil
	}
	var out []cliCall
	for _, seg := range shellSegments(line) {
		if inner, ok := shellDashC(seg); ok {
			out = append(out, callsInLine(inner, lineNo)...)
			continue
		}
		if c, ok := callInSegment(seg); ok {
			c.Line = lineNo
			out = append(out, c)
		}
	}
	return out
}

var dashCRe = regexp.MustCompile(`^-[A-Za-z]*c$`)

// shellDashC returns the script of "bash -c '...'" and the like.
func shellDashC(seg string) (string, bool) {
	_, f := splitWords(seg)
	i := skipWrappers(f, 0)
	if i >= len(f) {
		return "", false
	}
	switch path.Base(f[i]) {
	case "sh", "bash", "zsh", "dash":
	default:
		return "", false
	}
	for i++; i+1 < len(f) && strings.HasPrefix(f[i], "-"); i++ {
		if dashCRe.MatchString(f[i]) {
			return f[i+1], true
		}
		if strings.HasSuffix(f[i], "o") { // -o pipefail
			i++
		}
	}
	return "", false
}

var assignRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

func callInSegment(seg string) (cliCall, bool) {
	c, ok := callInSegment0(seg)
	if ok {
		_, f := splitWords(seg)
		for k := 0; k < len(f); k++ {
			w := f[k]
			if w == "env" && k+1 < len(f) && (f[k+1] == "-i" || f[k+1] == "--ignore-environment" || f[k+1] == "-") {
				c.CleanEnv = true
			}
			switch w {
			case "runuser", "setpriv", "su-exec", "gosu", "chpst", "su":
				c.OtherUser = true
			case "sudo":
				other, keep := false, false
				for m := k + 1; m < len(f) && strings.HasPrefix(f[m], "-"); m++ {
					if f[m] == "-u" || strings.HasPrefix(f[m], "--user") {
						other = true
					}
					// -E passes the environment, secrets included.
					if f[m] == "-E" || strings.HasPrefix(f[m], "--preserve-env") {
						keep = true
					}
				}
				if other && !keep {
					c.OtherUser = true
				}
			}
		}
	}
	return c, ok
}

// runWrappers run the rest of the line as a command, after their own
// options; argWrappers also take one argument before it.
var runWrappers = map[string]bool{"sudo": true, "env": true, "time": true, "nohup": true, "exec": true, "command": true, "then": true, "do": true, "else": true, "!": true, "xargs": true, "stdbuf": true, "nice": true, "ionice": true, "xvfb-run": true, "chrt": false, "taskset": false, "runuser": true, "setpriv": true, "su-exec": true, "gosu": true, "unbuffer": true, "caffeinate": true, "flock": false}

// optWithArg are the options of each wrapper that take a separate value.
var optWithArg = map[string]map[string]bool{
	"sudo":     {"-u": true, "-g": true, "-C": true, "-h": true, "-p": true, "-r": true, "-t": true, "-U": true, "-D": true, "--user": true, "--group": true},
	"env":      {"-u": true, "-C": true, "-S": true, "--unset": true, "--chdir": true},
	"timeout":  {"-s": true, "-k": true, "--signal": true, "--kill-after": true},
	"nice":     {"-n": true, "--adjustment": true},
	"ionice":   {"-c": true, "-n": true, "-p": true},
	"runuser":  {"-u": true, "-g": true, "-G": true, "--user": true, "--group": true},
	"xvfb-run": {"-n": true, "-s": true, "-e": true, "-f": true, "-w": true, "-p": true, "--server-num": true, "--server-args": true},
	"stdbuf":   {"-i": true, "-o": true, "-e": true},
	"xargs":    {"-I": true, "-n": true, "-P": true, "-d": true, "-L": true, "-s": true, "-E": true, "-a": true},
	"chpst":    {"-u": true, "-U": true},
	"su":       {"-c": false, "-s": true, "-g": true, "-G": true},
}

// lookupAt reports whether the command at f[i] only looks another one
// up: "command -v", "type", "which", "hash".
func lookupAt(f []string, i int) bool {
	w := f[i]
	switch w {
	case "type", "which", "hash", "whereis":
		return true
	case "command":
		return i+1 < len(f) && (strings.HasPrefix(f[i+1], "-v") || strings.HasPrefix(f[i+1], "-V"))
	}
	return false
}

// skipWrappers steps over variable assignments and commands that run
// another command (sudo, env, timeout 30m, nice -n 5, xvfb-run -a, ...),
// returning the index of the word that is the real command.
func skipWrappers(f []string, i int) int {
	for i < len(f) {
		w := f[i]
		switch {
		case assignRe.MatchString(w):
			i++
		case lookupAt(f, i):
			return i
		case w == "timeout":
			i++
			for i < len(f) && strings.HasPrefix(f[i], "-") {
				if optWithArg["timeout"][f[i]] && i+1 < len(f) {
					i++
				}
				i++
			}
			i++ // the duration
		case runWrappers[w]:
			i++
			for i < len(f) && strings.HasPrefix(f[i], "-") && f[i] != "--" {
				if optWithArg[w][f[i]] && i+1 < len(f) {
					i++
				}
				i++
			}
			if i < len(f) && f[i] == "--" {
				i++
			}
		default:
			return i
		}
	}
	return i
}

func callInSegment0(seg string) (cliCall, bool) {
	raw, f := splitWords(seg)
	i := skipWrappers(f, 0)
	if i >= len(f) {
		return cliCall{}, false
	}
	w := f[i]
	switch {
	case lookupAt(f, i):
		return cliCall{}, false // looks a command up, doesn't run it
	case w == "npx" || w == "bunx" || w == "pnpx" || w == "uvx" || w == "pipx":
		i++
		for i < len(f) && strings.HasPrefix(f[i], "-") {
			i++
		}
		if i < len(f) && (f[i] == "run") {
			i++
		}
		return pkgCall(raw, f, i)
	case w == "pnpm" || w == "yarn" || w == "bun" || w == "npm":
		if i+1 < len(f) && (f[i+1] == "dlx" || f[i+1] == "x" || f[i+1] == "exec") {
			i += 2
			for i < len(f) && strings.HasPrefix(f[i], "-") {
				i++
			}
			if i < len(f) && f[i] == "--" {
				i++
			}
			return pkgCall(raw, f, i)
		}
		return cliCall{}, false
	}
	return binCall(raw, i, path.Base(w))
}

func pkgCall(raw, f []string, i int) (cliCall, bool) {
	if i >= len(f) {
		return cliCall{}, false
	}
	pkg := f[i]
	if at := strings.LastIndex(pkg, "@"); at > 0 {
		pkg = pkg[:at]
	}
	for k := range agentCLIs {
		for _, p := range agentCLIs[k].Packages {
			if pkg == p {
				return finish(&agentCLIs[k], raw[i+1:])
			}
		}
	}
	return binCall(raw, i, path.Base(pkg))
}

func binCall(raw []string, i int, name string) (cliCall, bool) {
	for k := range agentCLIs {
		if agentCLIs[k].Bin == name {
			return finish(&agentCLIs[k], raw[i+1:])
		}
	}
	return cliCall{}, false
}

func finish(c *agentCLI, args []string) (cliCall, bool) {
	first := ""
	if len(args) > 0 {
		first = strings.Trim(args[0], `"'`)
	}
	for _, s := range c.Skip {
		if first == s {
			return cliCall{}, false
		}
	}
	if len(c.Need) > 0 {
		ok := false
		for _, n := range c.Need {
			if first == n {
				ok = true
			}
		}
		if !ok {
			return cliCall{}, false
		}
	}
	return cliCall{CLI: c, Args: strings.Join(args, " ")}, true
}
